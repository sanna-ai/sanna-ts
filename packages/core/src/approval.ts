/**
 * Sanna Protocol — Constitution Approval Workflow
 *
 * Multi-party approval for constitutions with Ed25519 signatures.
 *
 * Two formats exist:
 *
 *  - v2 revision-bound envelopes (createConstitutionApproval /
 *    addConstitutionApproval / verifyConstitutionApproval). These are the
 *    only approvals that can establish acceptance. Each approval signature
 *    covers a domain-separated, versioned message over the full terms
 *    (exact author-signed revision, requester, quorum, request window) plus
 *    the approver key id and approval time. The constitution author is
 *    verified against a trusted key supplied by the caller, never against a
 *    key the document declares about itself.
 *
 *  - Legacy ApprovalRequest records (createApprovalRequest / signApproval /
 *    verifyApproval). These bind only the narrow policy_hash and do not
 *    authenticate quorum, expiry or requester. They are retained for
 *    diagnostics only and are never accepted by the CLI or MCP readers.
 */

import { createHash, randomUUID, KeyObject } from "node:crypto";

import { canonicalize, hashObj } from "./hashing.js";
import { sign, verify, getKeyId, assertEd25519Key, describeEd25519KeyProblem } from "./crypto.js";
import {
  computeCanonicalSignableJson,
  verifyConstitutionSignature,
} from "./constitution.js";
import { readFileSync } from "node:fs";
import { safeWriteJson } from "./safe-io.js";
import { verifyReceipt } from "./verifier.js";
import type {
  ApprovalRequest,
  ApprovalSignature,
  ApprovalStatus,
  ApprovalVerificationResult,
  Constitution,
} from "./types.js";

// ── v2 revision-bound approval envelope ─────────────────────────────

/** Envelope format identifier for revision-bound approval sidecars. */
export const APPROVAL_ENVELOPE_FORMAT = "sanna.constitution_approval";
/** Envelope version. Readers reject any other version. */
export const APPROVAL_ENVELOPE_VERSION = 2;

/** Domain tag mixed into every v2 approval signature (domain separation). */
const APPROVAL_SIGNATURE_DOMAIN = "sanna.constitution_approval.signature.v2";
/** Domain tag for the constitution revision digest. */
const REVISION_DIGEST_DOMAIN = "sanna.constitution_revision.v1";

/** Tolerated clock skew for "not in the future" checks. */
const CLOCK_SKEW_MS = 5 * 60_000;

const KEY_ID_RE = /^[0-9a-f]{64}$/;
const ISO_TIMESTAMP_RE =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;
/** Only v2 author signatures cover the full authored policy form. */
const REQUIRED_AUTHOR_SCHEME = "constitution_sig_v2";

/**
 * Identifies the exact author-signed revision of a constitution.
 *
 * policy_hash is the protocol's (intentionally narrow) hash and is carried
 * unchanged for cross-reference with receipts. revision_digest is the
 * binding value: it covers the bytes the author signed (v2 canonical form;
 * v1-signed constitutions are refused), the author key id, the scheme, and
 * the signature value itself.
 */
export interface ConstitutionRevision {
  policy_hash: string;
  author_key_id: string;
  signature_scheme: string;
  revision_digest: string;
}

/** Terms authenticated by every approval signature. */
export interface ConstitutionApprovalTerms {
  request_id: string;
  revision: ConstitutionRevision;
  requester: string;
  requested_at: string;
  expires_at: string;
  required_approvals: number;
}

export interface ConstitutionApprovalEntry {
  approver_key_id: string;
  approved_at: string;
  signature: string;
}

export type ConstitutionApprovalState =
  | "approved"
  | "pending"
  | "stale"
  | "expired"
  | "invalid"
  | "legacy"
  | "author_unverified";

export interface ConstitutionApprovalEnvelope {
  format: typeof APPROVAL_ENVELOPE_FORMAT;
  version: typeof APPROVAL_ENVELOPE_VERSION;
  terms: ConstitutionApprovalTerms;
  approvals: ConstitutionApprovalEntry[];
  /**
   * Advisory only, written for human readers. Never trusted by verifiers;
   * acceptance is always recomputed by verifyConstitutionApproval.
   */
  status?: "pending" | "approved";
}

export interface ConstitutionApprovalDetail {
  approver_key_id: string;
  trusted: boolean;
  signature_valid: boolean;
  counted: boolean;
  error?: string;
}

export interface ConstitutionApprovalVerification {
  /** True only when every check passed and the quorum is met. */
  accepted: boolean;
  state: ConstitutionApprovalState;
  errors: string[];
  warnings: string[];
  revision_matches: boolean;
  expired: boolean;
  required_count: number | null;
  verified_count: number;
  verified_key_ids: string[];
  expires_at: string | null;
  details: ConstitutionApprovalDetail[];
}

export interface CreateConstitutionApprovalOptions {
  requester: string;
  required_approvals?: number;
  expires_in_hours?: number;
  /** Override the current time (tests / deterministic tooling). */
  now?: Date;
}

export interface ConstitutionApprovalTimeOptions {
  /** Override the current time (tests / deterministic tooling). */
  now?: Date;
}

export type ConstitutionApprovalErrorCode =
  | ConstitutionApprovalState
  | "not_eligible"
  | "duplicate"
  | "already_approved";

/** Raised when an approval operation is refused. `code` mirrors the state. */
export class ConstitutionApprovalError extends Error {
  readonly code: ConstitutionApprovalErrorCode;
  constructor(code: ConstitutionApprovalErrorCode, message: string) {
    super(message);
    this.name = "ConstitutionApprovalError";
    this.code = code;
  }
}

function sha256Hex(s: string): string {
  return createHash("sha256").update(s, "utf-8").digest("hex");
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function parseTimestamp(value: unknown): number | null {
  if (typeof value !== "string" || !ISO_TIMESTAMP_RE.test(value)) return null;
  const t = Date.parse(value);
  return Number.isFinite(t) ? t : null;
}

function isPositiveInteger(n: unknown): n is number {
  return typeof n === "number" && Number.isSafeInteger(n) && n >= 1;
}

function nowMs(options?: ConstitutionApprovalTimeOptions): number {
  const t = options?.now ? options.now.getTime() : Date.now();
  if (!Number.isFinite(t)) throw new Error("Invalid 'now' override");
  return t;
}

/**
 * Compute the revision identifier for a constitution after verifying its
 * author signature with a trusted key supplied by the caller.
 *
 * Throws if the constitution is unsigned or the signature does not verify
 * under trustedAuthorKey. The key id the document declares is never used
 * as a source of trust.
 */
export function computeConstitutionRevision(
  constitution: Constitution,
  trustedAuthorKey: KeyObject,
): ConstitutionRevision {
  const sig = constitution.provenance?.signature;
  if (!sig || !sig.value) {
    throw new ConstitutionApprovalError(
      "author_unverified",
      "Constitution is not Ed25519-signed; sign it before requesting approval",
    );
  }
  const authorKeyProblem = describeEd25519KeyProblem(trustedAuthorKey, "any", "Trusted author key");
  if (authorKeyProblem !== null) {
    throw new ConstitutionApprovalError("author_unverified", authorKeyProblem);
  }
  if (!verifyConstitutionSignature(constitution, trustedAuthorKey)) {
    throw new ConstitutionApprovalError(
      "author_unverified",
      "Constitution author signature does not verify under the trusted author key",
    );
  }
  if (sig.scheme !== REQUIRED_AUTHOR_SCHEME || !constitution.policy_hash) {
    // v1's signed form omits authored fields (e.g. reasoning, composition
    // defaults, cli_permissions.inspect_scripts), so those fields are not
    // author-authenticated and a v1 signature cannot anchor an exact revision.
    throw new ConstitutionApprovalError(
      "author_unverified",
      `Constitution is signed with scheme '${sig.scheme}', but revision-bound approval requires ` +
        `'${REQUIRED_AUTHOR_SCHEME}'. Have the author re-sign it with ` +
        "`sanna sign <constitution> --private-key <author-key>` (which produces " +
        `${REQUIRED_AUTHOR_SCHEME}), review the re-signed document, then request a fresh approval.`,
    );
  }
  const authorKeyId = getKeyId(trustedAuthorKey);

  // Under v2 the signed payload is the full canonical policy form, so the
  // digest covers exactly what the author authenticated — nothing more.
  const revisionDigest = hashObj({
    domain: REVISION_DIGEST_DOMAIN,
    policy_hash: constitution.policy_hash,
    author_key_id: authorKeyId,
    signature_scheme: sig.scheme,
    signature_value: sig.value.replace(/[\t\n\r ]/g, ""),
    signed_payload_sha256: sha256Hex(computeCanonicalSignableJson(constitution, 2)),
  });

  return {
    policy_hash: constitution.policy_hash,
    author_key_id: authorKeyId,
    signature_scheme: sig.scheme,
    revision_digest: revisionDigest,
  };
}

function approvalSigningBytes(
  terms: ConstitutionApprovalTerms,
  approverKeyId: string,
  approvedAt: string,
): Buffer {
  return Buffer.from(
    canonicalize({
      domain: APPROVAL_SIGNATURE_DOMAIN,
      envelope_format: APPROVAL_ENVELOPE_FORMAT,
      envelope_version: APPROVAL_ENVELOPE_VERSION,
      terms,
      approver_key_id: approverKeyId,
      approved_at: approvedAt,
    }),
    "utf-8",
  );
}

/**
 * Create a new, empty v2 approval envelope for the current author-signed
 * revision of a constitution.
 */
export function createConstitutionApproval(
  constitution: Constitution,
  trustedAuthorKey: KeyObject,
  options: CreateConstitutionApprovalOptions,
): ConstitutionApprovalEnvelope {
  const requiredApprovals = options.required_approvals ?? 1;
  const expiresInHours = options.expires_in_hours ?? 72;
  if (!isPositiveInteger(requiredApprovals)) {
    throw new ConstitutionApprovalError(
      "invalid",
      `required_approvals must be a positive integer, got ${String(requiredApprovals)}`,
    );
  }
  if (typeof expiresInHours !== "number" || !Number.isFinite(expiresInHours) || expiresInHours <= 0) {
    throw new ConstitutionApprovalError(
      "invalid",
      `expires_in_hours must be a positive finite number, got ${String(expiresInHours)}`,
    );
  }
  if (typeof options.requester !== "string" || options.requester.trim() === "") {
    throw new ConstitutionApprovalError("invalid", "requester must be a non-empty string");
  }

  const revision = computeConstitutionRevision(constitution, trustedAuthorKey);
  const now = nowMs(options);
  const expires = now + Math.round(expiresInHours * 3600_000);

  return {
    format: APPROVAL_ENVELOPE_FORMAT,
    version: APPROVAL_ENVELOPE_VERSION,
    terms: {
      request_id: randomUUID(),
      revision,
      requester: options.requester,
      requested_at: new Date(now).toISOString(),
      expires_at: new Date(expires).toISOString(),
      required_approvals: requiredApprovals,
    },
    approvals: [],
    status: "pending",
  };
}

function exactKeys(obj: Record<string, unknown>, allowed: string[], required: string[], where: string): string | null {
  for (const k of Object.keys(obj)) {
    if (!allowed.includes(k)) return `${where}: unexpected field '${k}'`;
  }
  for (const k of required) {
    if (!(k in obj)) return `${where}: missing field '${k}'`;
  }
  return null;
}

/**
 * Strictly parse a v2 envelope. Returns the typed envelope or an error.
 * Unknown fields are rejected so that nothing unauthenticated can ride
 * alongside the signed terms.
 */
function parseEnvelope(raw: unknown): { envelope?: ConstitutionApprovalEnvelope; error?: string } {
  if (!isPlainObject(raw)) return { error: "Approval sidecar is not a JSON object" };
  if (raw.format !== APPROVAL_ENVELOPE_FORMAT) return { error: "Unrecognized approval envelope format" };
  if (raw.version !== APPROVAL_ENVELOPE_VERSION) {
    return { error: `Unsupported approval envelope version: ${String(raw.version)}` };
  }
  let err = exactKeys(raw, ["format", "version", "terms", "approvals", "status"], ["format", "version", "terms", "approvals"], "envelope");
  if (err) return { error: err };
  if (raw.status !== undefined && raw.status !== "pending" && raw.status !== "approved") {
    return { error: "envelope: status must be 'pending' or 'approved' when present" };
  }

  const terms = raw.terms;
  if (!isPlainObject(terms)) return { error: "terms must be an object" };
  const termKeys = ["request_id", "revision", "requester", "requested_at", "expires_at", "required_approvals"];
  err = exactKeys(terms, termKeys, termKeys, "terms");
  if (err) return { error: err };
  if (typeof terms.request_id !== "string" || terms.request_id === "") return { error: "terms.request_id must be a non-empty string" };
  if (typeof terms.requester !== "string" || terms.requester.trim() === "") return { error: "terms.requester must be a non-empty string" };
  if (typeof terms.requested_at !== "string" || typeof terms.expires_at !== "string") {
    return { error: "terms.requested_at and terms.expires_at must be strings" };
  }
  if (!isPositiveInteger(terms.required_approvals)) {
    return { error: "terms.required_approvals must be a positive integer" };
  }

  const rev = terms.revision;
  if (!isPlainObject(rev)) return { error: "terms.revision must be an object" };
  const revKeys = ["policy_hash", "author_key_id", "signature_scheme", "revision_digest"];
  err = exactKeys(rev, revKeys, revKeys, "terms.revision");
  if (err) return { error: err };
  for (const k of revKeys) {
    if (typeof rev[k] !== "string" || rev[k] === "") return { error: `terms.revision.${k} must be a non-empty string` };
  }

  if (!Array.isArray(raw.approvals)) return { error: "approvals must be an array" };
  const entryKeys = ["approver_key_id", "approved_at", "signature"];
  for (const [i, entry] of raw.approvals.entries()) {
    if (!isPlainObject(entry)) return { error: `approvals[${i}] must be an object` };
    err = exactKeys(entry, entryKeys, entryKeys, `approvals[${i}]`);
    if (err) return { error: err };
    if (typeof entry.approver_key_id !== "string" || !KEY_ID_RE.test(entry.approver_key_id)) {
      return { error: `approvals[${i}].approver_key_id must be a 64-char lowercase hex key id` };
    }
    if (typeof entry.approved_at !== "string" || typeof entry.signature !== "string" || entry.signature === "") {
      return { error: `approvals[${i}] has malformed approved_at or signature` };
    }
  }

  return { envelope: raw as unknown as ConstitutionApprovalEnvelope };
}

function isLegacyApprovalRecord(raw: unknown): boolean {
  return isPlainObject(raw) && raw.format === undefined && "constitution_hash" in raw && "approvals" in raw;
}

/** True if the value claims to be a v2 approval envelope (not yet verified). */
export function isConstitutionApprovalEnvelope(raw: unknown): boolean {
  return isPlainObject(raw) && raw.format === APPROVAL_ENVELOPE_FORMAT;
}

function trustedKeyMap(keys: readonly KeyObject[]): Map<string, KeyObject> {
  // Key ids are derived from the trusted key material itself, so a
  // duplicated key collapses to one entry and labels cannot be spoofed.
  // Callers admit only Ed25519 keys (see approverKeysProblem).
  const map = new Map<string, KeyObject>();
  for (const k of keys) map.set(getKeyId(k), k);
  return map;
}

/** Why the configured trusted approver set cannot be admitted, or null. */
function approverKeysProblem(keys: readonly KeyObject[]): string | null {
  for (const [i, k] of keys.entries()) {
    const problem = describeEd25519KeyProblem(k, "any", `Trusted approver key #${i + 1}`);
    if (problem !== null) return problem;
  }
  return null;
}

function emptyResult(state: ConstitutionApprovalState, error: string): ConstitutionApprovalVerification {
  return {
    accepted: false,
    state,
    errors: [error],
    warnings: [],
    revision_matches: false,
    expired: false,
    required_count: null,
    verified_count: 0,
    verified_key_ids: [],
    expires_at: null,
    details: [],
  };
}

/**
 * Authoritatively verify an approval sidecar against the current
 * constitution.
 *
 * Accepted only if: the sidecar is a well-formed v2 envelope; the
 * constitution's author signature verifies under trustedAuthorKey; the
 * sidecar is bound to that exact revision; the request window is valid and
 * unexpired; no trusted approval signature is invalid; no approver key
 * appears twice; and at least required_approvals distinct trusted keys
 * produced valid signatures over the full terms.
 *
 * Any self-asserted `status` in the sidecar is ignored.
 */
export function verifyConstitutionApproval(
  raw: unknown,
  constitution: Constitution,
  trustedAuthorKey: KeyObject,
  trustedApproverKeys: readonly KeyObject[],
  options: ConstitutionApprovalTimeOptions = {},
): ConstitutionApprovalVerification {
  if (isLegacyApprovalRecord(raw)) {
    return emptyResult(
      "legacy",
      "Legacy approval record is diagnostic only: it is not bound to an author-signed " +
        "revision and does not authenticate quorum, expiry or requester. Create a fresh approval request.",
    );
  }

  const parsed = parseEnvelope(raw);
  if (!parsed.envelope) return emptyResult("invalid", parsed.error ?? "Malformed approval envelope");
  const env = parsed.envelope;
  const terms = env.terms;

  const result: ConstitutionApprovalVerification = {
    accepted: false,
    state: "invalid",
    errors: [],
    warnings: [],
    revision_matches: false,
    expired: false,
    required_count: terms.required_approvals,
    verified_count: 0,
    verified_key_ids: [],
    expires_at: terms.expires_at,
    details: [],
  };
  const fail = (state: ConstitutionApprovalState, msg: string) => {
    result.state = state;
    result.errors.push(msg);
    result.accepted = false;
    return result;
  };

  // 1. Author, with a trusted key independent of the document.
  let current: ConstitutionRevision;
  try {
    current = computeConstitutionRevision(constitution, trustedAuthorKey);
  } catch (e) {
    return fail("author_unverified", (e as Error).message);
  }

  // 2. Exact revision binding.
  if (canonicalize(terms.revision) !== canonicalize(current)) {
    return fail(
      "stale",
      "Approval is stale: it is bound to a different constitution revision than the current " +
        "author-signed document. A fresh approval is required.",
    );
  }
  result.revision_matches = true;

  // 3. Request window.
  const now = nowMs(options);
  const requestedAt = parseTimestamp(terms.requested_at);
  const expiresAt = parseTimestamp(terms.expires_at);
  if (requestedAt === null || expiresAt === null) {
    return fail("invalid", "terms.requested_at / terms.expires_at must be valid ISO 8601 timestamps");
  }
  if (expiresAt <= requestedAt) return fail("invalid", "terms.expires_at must be after terms.requested_at");
  if (requestedAt > now + CLOCK_SKEW_MS) return fail("invalid", "terms.requested_at is in the future");
  if (now >= expiresAt) {
    result.expired = true;
    return fail("expired", `Approval request expired at ${terms.expires_at}`);
  }

  // 4. Approvals: distinct, trusted, validly signed over the full terms.
  // Only Ed25519 keys are admitted to the trusted approver set.
  const approverProblem = approverKeysProblem(trustedApproverKeys);
  if (approverProblem !== null) return fail("invalid", approverProblem);
  const trusted = trustedKeyMap(trustedApproverKeys);
  const seen = new Set<string>();
  const counted = new Set<string>();
  let fatal: string | null = null;

  for (const entry of env.approvals) {
    const detail: ConstitutionApprovalDetail = {
      approver_key_id: entry.approver_key_id,
      trusted: trusted.has(entry.approver_key_id),
      signature_valid: false,
      counted: false,
    };
    result.details.push(detail);

    if (seen.has(entry.approver_key_id)) {
      detail.error = "Duplicate approval from the same key";
      fatal ??= `Duplicate approval from key ${entry.approver_key_id}`;
      continue;
    }
    seen.add(entry.approver_key_id);

    const approvedAt = parseTimestamp(entry.approved_at);
    if (approvedAt === null || approvedAt < requestedAt || approvedAt >= expiresAt || approvedAt > now + CLOCK_SKEW_MS) {
      detail.error = "approved_at is malformed or outside the request window";
      if (detail.trusted) fatal ??= `Approval from ${entry.approver_key_id} has an invalid approved_at`;
      continue;
    }

    const pub = trusted.get(entry.approver_key_id);
    if (!pub) {
      detail.error = "Approver key is not in the trusted approver set";
      result.warnings.push(`Ignoring approval from untrusted key ${entry.approver_key_id}`);
      continue;
    }

    let valid = false;
    try {
      valid = verify(approvalSigningBytes(terms, entry.approver_key_id, entry.approved_at), entry.signature, pub);
    } catch (e) {
      detail.error = (e as Error).message;
    }
    detail.signature_valid = valid;
    if (!valid) {
      detail.error ??= "Signature does not verify over the approval terms";
      fatal ??= `Approval signature from trusted key ${entry.approver_key_id} does not verify`;
      continue;
    }
    detail.counted = true;
    counted.add(entry.approver_key_id);
  }

  result.verified_count = counted.size;
  result.verified_key_ids = [...counted];

  if (fatal) return fail("invalid", fatal);

  if (counted.size >= terms.required_approvals) {
    result.state = "approved";
    result.accepted = true;
  } else {
    result.state = "pending";
    result.errors.push(
      `Quorum not met: ${counted.size}/${terms.required_approvals} distinct trusted approvals`,
    );
  }
  return result;
}

/**
 * Add an approval from approverPrivateKey to a v2 envelope.
 *
 * The existing envelope is fully verified first; stale, expired, invalid,
 * legacy or already-approved sidecars are refused. The signer must be in
 * the trusted approver set and must not already have approved. The input
 * is not mutated; a new envelope is returned, so a failed or retried call
 * never leaves partial state behind.
 */
export function addConstitutionApproval(
  raw: unknown,
  constitution: Constitution,
  trustedAuthorKey: KeyObject,
  approverPrivateKey: KeyObject,
  trustedApproverKeys: readonly KeyObject[],
  options: ConstitutionApprovalTimeOptions = {},
): ConstitutionApprovalEnvelope {
  const signerProblem = describeEd25519KeyProblem(approverPrivateKey, "private", "Approver signing key");
  if (signerProblem !== null) throw new ConstitutionApprovalError("not_eligible", signerProblem);
  const pre = verifyConstitutionApproval(raw, constitution, trustedAuthorKey, trustedApproverKeys, options);
  if (pre.state === "approved") {
    throw new ConstitutionApprovalError("already_approved", "Approval request has already reached its quorum");
  }
  if (pre.state !== "pending") {
    throw new ConstitutionApprovalError(
      pre.state,
      `Refusing to add approval (${pre.state}): ${pre.errors.join("; ")}`,
    );
  }

  const env = structuredClone(raw as ConstitutionApprovalEnvelope);
  const signerKeyId = getKeyId(approverPrivateKey);
  if (!trustedKeyMap(trustedApproverKeys).has(signerKeyId)) {
    throw new ConstitutionApprovalError(
      "not_eligible",
      `Signer key ${signerKeyId} is not in the trusted approver set`,
    );
  }
  if (env.approvals.some((a) => a.approver_key_id === signerKeyId)) {
    throw new ConstitutionApprovalError(
      "duplicate",
      `Approver ${signerKeyId} has already approved this request; a distinct trusted key is required`,
    );
  }

  const approvedAt = new Date(nowMs(options)).toISOString();
  env.approvals.push({
    approver_key_id: signerKeyId,
    approved_at: approvedAt,
    signature: sign(approvalSigningBytes(env.terms, signerKeyId, approvedAt), approverPrivateKey),
  });

  const post = verifyConstitutionApproval(env, constitution, trustedAuthorKey, trustedApproverKeys, options);
  if (post.state !== "approved" && post.state !== "pending") {
    throw new ConstitutionApprovalError(post.state, `Approval did not verify: ${post.errors.join("; ")}`);
  }
  env.status = post.accepted ? "approved" : "pending";
  return env;
}

/** Unauthenticated, display-only view of an approval sidecar. */
export interface ApprovalSidecarDiagnostics {
  format: "v2" | "legacy" | "unknown";
  authenticated: false;
  claimed_status: unknown;
  claimed_request_id: unknown;
  claimed_requester: unknown;
  claimed_requested_at: unknown;
  claimed_expires_at: unknown;
  claimed_required_approvals: unknown;
  claimed_policy_hash: unknown;
  approval_entries: number;
  note: string;
}

/**
 * Describe an approval sidecar for diagnostics. Nothing returned here is
 * authenticated; use verifyConstitutionApproval for any decision.
 */
export function inspectApprovalSidecar(raw: unknown): ApprovalSidecarDiagnostics {
  const base: ApprovalSidecarDiagnostics = {
    format: "unknown",
    authenticated: false,
    claimed_status: null,
    claimed_request_id: null,
    claimed_requester: null,
    claimed_requested_at: null,
    claimed_expires_at: null,
    claimed_required_approvals: null,
    claimed_policy_hash: null,
    approval_entries: 0,
    note: "Unauthenticated diagnostics; do not use for acceptance decisions.",
  };
  if (!isPlainObject(raw)) return base;
  const entries = Array.isArray(raw.approvals) ? raw.approvals.length : 0;
  if (isConstitutionApprovalEnvelope(raw)) {
    const terms = isPlainObject(raw.terms) ? raw.terms : {};
    const rev = isPlainObject(terms.revision) ? terms.revision : {};
    return {
      ...base,
      format: "v2",
      claimed_status: raw.status ?? null,
      claimed_request_id: terms.request_id ?? null,
      claimed_requester: terms.requester ?? null,
      claimed_requested_at: terms.requested_at ?? null,
      claimed_expires_at: terms.expires_at ?? null,
      claimed_required_approvals: terms.required_approvals ?? null,
      claimed_policy_hash: rev.policy_hash ?? null,
      approval_entries: entries,
    };
  }
  if (isLegacyApprovalRecord(raw)) {
    return {
      ...base,
      format: "legacy",
      claimed_status: raw.status ?? null,
      claimed_request_id: raw.id ?? null,
      claimed_requester: raw.requester ?? null,
      claimed_requested_at: raw.requested_at ?? null,
      claimed_expires_at: raw.expires_at ?? null,
      claimed_required_approvals: raw.required_approvals ?? null,
      claimed_policy_hash: raw.constitution_hash ?? null,
      approval_entries: entries,
      note: "Legacy approval record: diagnostics only, never accepted.",
    };
  }
  return base;
}

// ── Receipt → revision → approval linkage ───────────────────────────
//
// A receipt can only be tied to an approved revision through fields the
// receipt itself authenticates. The narrow policy_hash does not identify an
// exact author-signed revision, and constitution_ref.constitution_approval is
// excluded from the fingerprint (spec §2.6) and limited by the pinned schema
// to records that are not revision-bound envelopes. The protocol-compatible
// reference is the constitution author-signature block that spec §2.6 and the
// pinned receipt schema already define on constitution_ref (signature,
// key_id, signed_by, signed_at, scheme, signature_verified). Every one of
// those fields is covered by both the fingerprint and the receipt signature.

const CONSTITUTION_SIG_SCHEMES = new Set(["constitution_sig_v1", "constitution_sig_v2"]);

function normalizeSignatureValue(v: string): string {
  return v.replace(/[\t\n\r ]/g, "");
}

/**
 * Build a receipt constitution_ref for a loaded constitution, including the
 * schema-defined reference to its exact author signature.
 *
 * signature_verified is true only when trustedAuthorKey is supplied and the
 * author signature verifies under it; null when no key was supplied (not
 * attempted); "no_signature" for an unsigned constitution. Fields outside
 * the pinned schema are never emitted.
 */
export function buildReceiptConstitutionRef(
  constitution: Constitution,
  trustedAuthorKey?: KeyObject | null,
): Record<string, unknown> {
  const ref: Record<string, unknown> = {
    document_id: `${constitution.identity.agent_name}/${constitution.schema_version}`,
    policy_hash: constitution.policy_hash ?? "",
  };
  const sig = constitution.provenance?.signature;
  if (!sig || typeof sig.value !== "string" || sig.value === "") {
    ref.signature_verified = "no_signature";
    return ref;
  }
  let verified: boolean | null = null;
  if (trustedAuthorKey) {
    try {
      verified = verifyConstitutionSignature(constitution, trustedAuthorKey);
    } catch {
      verified = false;
    }
  }
  ref.signature = sig.value;
  ref.key_id = typeof sig.key_id === "string" && KEY_ID_RE.test(sig.key_id) ? sig.key_id : null;
  ref.signed_by = typeof sig.signed_by === "string" ? sig.signed_by : null;
  ref.signed_at = typeof sig.signed_at === "string" ? sig.signed_at : null;
  ref.scheme = CONSTITUTION_SIG_SCHEMES.has(sig.scheme) ? sig.scheme : null;
  ref.signature_verified = verified;
  return ref;
}

/**
 * Outcome of linking a receipt to the current author-signed revision.
 *
 *  - verified: the receipt signature verifies under the trusted receipt key
 *    and its authenticated constitution_ref names exactly the current
 *    revision (v2 scheme, trusted author key id, signature value,
 *    policy_hash) with signature_verified=true.
 *  - missing_reference: the receipt carries no nonblank author signature
 *    value (e.g. a historical receipt that records only document_id/
 *    policy_hash, or key_id/scheme/signature_verified without a signature).
 *    It remains inspectable, but cannot be linked to any approved revision.
 *  - unauthenticated_reference: a reference is present but the receipt was
 *    not verified under a trusted receipt key, so it is only a claim.
 *  - mismatched: the authenticated reference names a different revision
 *    (superseded, other author, v1 scheme, unsigned or unverified at
 *    generation time).
 *  - not_evaluated: the current revision could not be established (the
 *    constitution's author signature does not verify as a v2 revision under
 *    the trusted author key).
 */
export type ReceiptRevisionLinkageVerdict =
  | "verified"
  | "missing_reference"
  | "unauthenticated_reference"
  | "mismatched"
  | "not_evaluated";

export interface ReceiptConstitutionReference {
  policy_hash: unknown;
  key_id: unknown;
  scheme: unknown;
  signature_present: boolean;
  signature_verified: unknown;
}

export interface ReceiptRevisionLinkage {
  verdict: ReceiptRevisionLinkageVerdict;
  /** True only when verdict === "verified". */
  linked: boolean;
  /** Receipt signature (and integrity) verified under the trusted receipt key. */
  receipt_signature_verified: boolean;
  receipt_key_id: string | null;
  /** Reference as read from the receipt; authenticated only if receipt_signature_verified. */
  reference: ReceiptConstitutionReference | null;
  /** Diagnostics: whether the (possibly unauthenticated) reference names the current revision. */
  reference_matches_current: boolean;
  current_revision: ConstitutionRevision | null;
  errors: string[];
  warnings: string[];
}

/**
 * Determine whether a receipt is tied to the current author-signed revision
 * of a constitution. Every input is checked independently: the receipt
 * under trustedReceiptKey, the constitution author under trustedAuthorKey.
 * Nothing the receipt or constitution declares about its own keys is
 * trusted. Combine with verifyConstitutionApproval (which binds the sidecar
 * to the same current revision) via approvalChainVerdict.
 */
/**
 * Minimal local guard for the receipt-verification key. Returns a problem
 * description, or null when the key is an Ed25519 KeyObject (public, or
 * private from which the public key is derived). Checked before any key_id
 * is derived so an incompatible key yields a structured result rather than
 * an exception, and no identity is attributed to it.
 */
function receiptVerificationKeyProblem(key: unknown): string | null {
  if (!(key instanceof KeyObject)) {
    return "Trusted receipt key is not a KeyObject";
  }
  if (key.type !== "public" && key.type !== "private") {
    return `Trusted receipt key must be an Ed25519 public key (got a ${key.type} key)`;
  }
  if (key.asymmetricKeyType !== "ed25519") {
    return `Trusted receipt key must be an Ed25519 key (got ${key.asymmetricKeyType ?? "unknown"})`;
  }
  return null;
}

export function verifyReceiptRevisionLinkage(
  receipt: unknown,
  constitution: Constitution,
  trustedAuthorKey: KeyObject,
  trustedReceiptKey?: KeyObject | null,
): ReceiptRevisionLinkage {
  const receiptKeyProblem = trustedReceiptKey ? receiptVerificationKeyProblem(trustedReceiptKey) : null;
  const receiptKey = trustedReceiptKey && !receiptKeyProblem ? trustedReceiptKey : null;
  const out: ReceiptRevisionLinkage = {
    verdict: "not_evaluated",
    linked: false,
    receipt_signature_verified: false,
    receipt_key_id: receiptKey ? getKeyId(receiptKey) : null,
    reference: null,
    reference_matches_current: false,
    current_revision: null,
    errors: receiptKeyProblem
      ? [`${receiptKeyProblem}; the receipt cannot be authenticated and its constitution reference is unauthenticated`]
      : [],
    warnings: [],
  };
  const finish = (verdict: ReceiptRevisionLinkageVerdict, msg?: string): ReceiptRevisionLinkage => {
    out.verdict = verdict;
    out.linked = verdict === "verified";
    if (msg) out.errors.push(msg);
    return out;
  };

  if (!isPlainObject(receipt)) return finish("missing_reference", "Receipt is not a JSON object");

  // 1. Receipt authenticity under the trusted receipt key.
  if (receiptKeyProblem) {
    // Already recorded in errors; the receipt stays unauthenticated.
  } else if (receiptKey) {
    if (!isPlainObject(receipt.receipt_signature)) {
      out.warnings.push("Receipt is unsigned; its constitution reference is unauthenticated");
    } else {
      const v = verifyReceipt(receipt, receiptKey);
      out.receipt_signature_verified = v.valid && v.checks_performed.includes("signature");
      if (!out.receipt_signature_verified) {
        out.warnings.push(
          "Receipt did not verify under the trusted receipt key; its constitution reference is unauthenticated",
        );
      }
    }
  } else {
    out.warnings.push("No trusted receipt key supplied; the receipt's constitution reference is unauthenticated");
  }

  // 2. Current revision, established independently from the trusted author key.
  try {
    out.current_revision = computeConstitutionRevision(constitution, trustedAuthorKey);
  } catch (e) {
    return finish("not_evaluated", `Current revision could not be established: ${(e as Error).message}`);
  }
  const current = out.current_revision;
  const currentSig = normalizeSignatureValue(constitution.provenance.signature?.value ?? "");

  // 3. Reference carried by the receipt.
  const ref = receipt.constitution_ref;
  if (!isPlainObject(ref)) {
    return finish(
      "missing_reference",
      "Receipt has no constitution_ref; it cannot be linked to an approved revision",
    );
  }
  // Only an actual author signature value identifies an exact revision.
  // key_id / scheme / signature_verified without a signature (schema-
  // permitted on historical receipts) name no revision and are not a
  // reference to compare against.
  const signaturePresent =
    typeof ref.signature === "string" && normalizeSignatureValue(ref.signature) !== "";
  out.reference = {
    policy_hash: ref.policy_hash ?? null,
    key_id: ref.key_id ?? null,
    scheme: ref.scheme ?? null,
    signature_present: signaturePresent,
    signature_verified: ref.signature_verified ?? null,
  };
  if (!signaturePresent) {
    return finish(
      "missing_reference",
      "Receipt constitution_ref carries no author signature value, so it does not identify an exact " +
        "author-signed revision. Historical linkage to an approved revision cannot be established.",
    );
  }

  const mismatches: string[] = [];
  if (typeof ref.signature !== "string" || normalizeSignatureValue(ref.signature) !== currentSig) {
    mismatches.push("constitution_ref.signature does not match the current revision's author signature");
  }
  if (ref.key_id !== current.author_key_id) {
    mismatches.push("constitution_ref.key_id does not match the trusted author key");
  }
  if (ref.scheme !== current.signature_scheme) {
    mismatches.push(`constitution_ref.scheme is not ${current.signature_scheme}`);
  }
  if (ref.policy_hash !== current.policy_hash) {
    mismatches.push("constitution_ref.policy_hash does not match the current revision");
  }
  if (ref.signature_verified !== true) {
    mismatches.push("constitution_ref.signature_verified is not true (author not verified at generation time)");
  }
  out.reference_matches_current = mismatches.length === 0;

  // Never claim linkage from an unauthenticated reference.
  if (!out.receipt_signature_verified) {
    return finish(
      "unauthenticated_reference",
      "Receipt constitution reference is not authenticated by a trusted receipt key; " +
        "exact revision linkage cannot be claimed",
    );
  }
  if (mismatches.length > 0) {
    out.errors.push(...mismatches);
    return finish(
      "mismatched",
      "Receipt is bound to a different constitution revision than the current approved one",
    );
  }
  return finish("verified");
}

/**
 * Combined, machine-readable verdict for an approval check that may or may
 * not involve a receipt.
 *
 *  - approval_only: approval authenticated for the current revision; no
 *    receipt was evaluated, so nothing is claimed about any receipt.
 *  - verified_chain: approval authenticated AND receipt linkage verified.
 *  - missing_linkage / unauthenticated_linkage / mismatched_linkage:
 *    approval authenticated, but the receipt is not linked to it.
 *  - approval_not_accepted: the approval itself did not verify.
 *  - unsupported_approval_claim: the only approval offered was an envelope
 *    embedded in the receipt, which the pinned schema does not support.
 */
export type ApprovalChainVerdict =
  | "approval_only"
  | "verified_chain"
  | "missing_linkage"
  | "unauthenticated_linkage"
  | "mismatched_linkage"
  | "approval_not_accepted"
  | "unsupported_approval_claim";

export function approvalChainVerdict(
  approvalAccepted: boolean,
  linkage: ReceiptRevisionLinkage | null,
): ApprovalChainVerdict {
  if (!approvalAccepted) return "approval_not_accepted";
  if (!linkage) return "approval_only";
  switch (linkage.verdict) {
    case "verified":
      return "verified_chain";
    case "missing_reference":
      return "missing_linkage";
    case "unauthenticated_reference":
      return "unauthenticated_linkage";
    case "mismatched":
      return "mismatched_linkage";
    default:
      return "approval_not_accepted";
  }
}

/**
 * Classify constitution_ref.constitution_approval on a receipt. Only
 * "envelope" (a revision-bound sidecar pasted into the receipt) is
 * unsupported: the pinned schema does not admit it and the fingerprint
 * excludes the field.
 */
export function classifyEmbeddedApprovalClaim(
  receipt: unknown,
): "none" | "envelope" | "legacy" | "record" {
  if (!isPlainObject(receipt)) return "none";
  const ref = receipt.constitution_ref;
  if (!isPlainObject(ref)) return "none";
  const claim = ref.constitution_approval;
  if (claim === undefined || claim === null) return "none";
  if (isConstitutionApprovalEnvelope(claim)) return "envelope";
  if (isLegacyApprovalRecord(claim)) return "legacy";
  return "record";
}

// ── Legacy approval request creation (diagnostics only) ─────────────

export interface CreateApprovalOptions {
  required_approvals?: number;
  expires_in_hours?: number;
}

/**
 * Create a new approval request for a constitution.
 *
 * @deprecated Legacy format, diagnostics only. It binds only the narrow
 * policy_hash and does not authenticate quorum, expiry or requester. Use
 * createConstitutionApproval for approvals that can establish acceptance.
 *
 * @param constitutionHash SHA-256 hash of the constitution content
 * @param requester Identifier of the person requesting approval
 * @param options Configuration for required approvals and expiry
 */
export function createApprovalRequest(
  constitutionHash: string,
  requester: string,
  options: CreateApprovalOptions = {},
): ApprovalRequest {
  const requiredApprovals = options.required_approvals ?? 1;
  const expiresInHours = options.expires_in_hours ?? 72;

  const now = new Date();
  const expiresAt = new Date(now.getTime() + expiresInHours * 3600_000);

  return {
    id: randomUUID(),
    constitution_hash: constitutionHash,
    requester,
    requested_at: now.toISOString(),
    expires_at: expiresAt.toISOString(),
    status: "pending",
    required_approvals: requiredApprovals,
    approvals: [],
  };
}

// ── Approval signing ────────────────────────────────────────────────

/**
 * Build the signable data for an approval signature.
 * Signs: constitution_hash | request_id | approver_key_id
 */
function buildApprovalSignableData(
  requestId: string,
  constitutionHash: string,
  approverKeyId: string,
): Buffer {
  const signable = canonicalize({
    request_id: requestId,
    constitution_hash: constitutionHash,
    approver_key_id: approverKeyId,
  });
  return Buffer.from(signable, "utf-8");
}

/**
 * Add an approval signature to an approval request.
 *
 * Signs constitution_hash + request_id + approver_key_id with the
 * approver's Ed25519 private key. If the required number of approvals
 * is reached, the request status changes to "approved".
 *
 * @deprecated Legacy format, diagnostics only. Use addConstitutionApproval.
 *
 * @param request The approval request to sign
 * @param privateKey Ed25519 private key of the approver
 * @returns The updated request (mutated in place)
 */
export function signApproval(
  request: ApprovalRequest,
  privateKey: KeyObject,
): ApprovalRequest {
  if (request.status !== "pending") {
    throw new Error(
      `Cannot sign approval: request status is '${request.status}', expected 'pending'`,
    );
  }

  if (isApprovalExpired(request)) {
    request.status = "expired";
    throw new Error("Cannot sign approval: request has expired");
  }

  assertEd25519Key(privateKey, "private", "Approver signing key");
  const approverKeyId = getKeyId(privateKey);

  // Check for duplicate approvals
  if (request.approvals.some((a) => a.approver_key_id === approverKeyId)) {
    throw new Error(
      `Approver ${approverKeyId} has already signed this request`,
    );
  }

  const data = buildApprovalSignableData(
    request.id,
    request.constitution_hash,
    approverKeyId,
  );
  const signature = sign(data, privateKey);

  const approval: ApprovalSignature = {
    approver_key_id: approverKeyId,
    approved_at: new Date().toISOString(),
    signature,
  };

  request.approvals.push(approval);

  // Auto-approve when threshold reached
  if (request.approvals.length >= request.required_approvals) {
    request.status = "approved";
  }

  return request;
}

// ── Approval verification ───────────────────────────────────────────

/**
 * Verify all approval signatures on an approval request.
 *
 * @deprecated Legacy format, diagnostics only: a valid result here does NOT
 * mean the current constitution revision is approved. Use
 * verifyConstitutionApproval for acceptance decisions.
 *
 * @param request The approval request to verify
 * @param publicKeys Map from key_id to public KeyObject
 */
export function verifyApproval(
  request: ApprovalRequest,
  publicKeys: Map<string, KeyObject>,
): ApprovalVerificationResult {
  const details: ApprovalVerificationResult["details"] = [];
  const verifiedKeys = new Set<string>();
  const approvals = Array.isArray(request.approvals) ? request.approvals : [];

  for (const approval of approvals) {
    if (verifiedKeys.has(approval.approver_key_id)) {
      details.push({
        approver_key_id: approval.approver_key_id,
        signature_valid: false,
        error: "Duplicate approval from the same key",
      });
      continue;
    }
    const pubKey = publicKeys.get(approval.approver_key_id);
    if (!pubKey) {
      details.push({
        approver_key_id: approval.approver_key_id,
        signature_valid: false,
        error: "Public key not found",
      });
      continue;
    }

    try {
      const data = buildApprovalSignableData(
        request.id,
        request.constitution_hash,
        approval.approver_key_id,
      );
      const valid =
        getKeyId(pubKey) === approval.approver_key_id &&
        verify(data, approval.signature, pubKey);
      details.push({
        approver_key_id: approval.approver_key_id,
        signature_valid: valid,
      });
      if (valid) verifiedKeys.add(approval.approver_key_id);
    } catch (err) {
      details.push({
        approver_key_id: approval.approver_key_id,
        signature_valid: false,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  const verifiedCount = verifiedKeys.size;
  return {
    valid:
      isPositiveInteger(request.required_approvals) &&
      verifiedCount >= request.required_approvals,
    verified_count: verifiedCount,
    required_count: request.required_approvals,
    details,
  };
}

// ── Expiry check ────────────────────────────────────────────────────

/**
 * Check if an approval request has expired.
 */
export function isApprovalExpired(request: ApprovalRequest): boolean {
  return new Date(request.expires_at).getTime() < Date.now();
}

// ── Approval Store ──────────────────────────────────────────────────

export interface ApprovalStoreFilters {
  status?: ApprovalStatus;
  requester?: string;
  constitution_hash?: string;
}

/**
 * In-memory store for approval requests.
 * Optionally persists to a JSON file.
 */
export class ApprovalStore {
  private _requests = new Map<string, ApprovalRequest>();
  private _persistPath: string | null;

  constructor(persistPath?: string) {
    this._persistPath = persistPath ?? null;

    if (this._persistPath) {
      this._load();
    }
  }

  save(request: ApprovalRequest): string {
    this._requests.set(request.id, structuredClone(request));
    this._persist();
    return request.id;
  }

  get(id: string): ApprovalRequest | undefined {
    const req = this._requests.get(id);
    return req ? structuredClone(req) : undefined;
  }

  list(filters: ApprovalStoreFilters = {}): ApprovalRequest[] {
    const results: ApprovalRequest[] = [];
    for (const req of this._requests.values()) {
      if (filters.status && req.status !== filters.status) continue;
      if (filters.requester && req.requester !== filters.requester) continue;
      if (
        filters.constitution_hash &&
        req.constitution_hash !== filters.constitution_hash
      )
        continue;
      results.push(structuredClone(req));
    }
    return results;
  }

  updateStatus(id: string, status: ApprovalStatus): boolean {
    const req = this._requests.get(id);
    if (!req) return false;
    req.status = status;
    this._persist();
    return true;
  }

  private _persist(): void {
    if (!this._persistPath) return;
    safeWriteJson(this._persistPath, Array.from(this._requests.values()));
  }

  private _load(): void {
    if (!this._persistPath) return;
    try {
      const raw = readFileSync(this._persistPath, "utf-8");
      const arr = JSON.parse(raw) as ApprovalRequest[];
      for (const req of arr) {
        this._requests.set(req.id, req);
      }
    } catch {
      // File doesn't exist yet — start empty
    }
  }
}
