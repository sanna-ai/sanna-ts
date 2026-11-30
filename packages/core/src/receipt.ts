/**
 * Sanna Protocol — Receipt module
 *
 * Fingerprint computation, receipt signing, and receipt construction.
 * See Sanna specification v1.0, Sections 2 and 4.
 */

import { randomUUID } from "node:crypto";
import type { KeyObject } from "node:crypto";

import {
  EMPTY_HASH,
  LEGACY_RECEIPT_CANONICAL_PROFILE,
  RECEIPT_CANONICAL_PROFILE,
  assertReceiptIntegersInteroperable,
  canonicalizeReceipt,
  hashContent,
  hashReceiptObj,
  receiptKeyOrderDiverges,
} from "./hashing.js";
import type { ReceiptCanonicalProfile } from "./hashing.js";
import { sign, getKeyId, sanitizeForSigning, assertEd25519Key } from "./crypto.js";
import type { Receipt, CheckResult, ReceiptSignature, ContentMode } from "./types.js";

// ── Constants ────────────────────────────────────────────────────────

export const SPEC_VERSION = "1.5";
export const CHECKS_VERSION = "10"; // SAN-370 v1.5: agent_identity_hash at field 21
export const TOOL_VERSION = "1.6.0"; // 1.6.0 candidate: minor bump (fingerprint-affecting release; no patch per versioning rule)
export const TOOL_NAME = "sanna-ts"; // v1.4: canonical SDK identity per spec §2.17

// ── Fingerprint computation ──────────────────────────────────────────

/**
 * Compute the 14-field fingerprint components for a receipt.
 * Returns the pipe-delimited fingerprint input string.
 *
 * Fields 1-12: (original)
 * Field 13: parent_receipts_hash — SHA-256 of canonicalized parent_receipts. EMPTY_HASH if null/absent.
 * Field 14: workflow_id_hash — SHA-256 of UTF-8 workflow_id. EMPTY_HASH if null/absent.
 *
 * See spec §4.1 for the full algorithm.
 *
 * Every hash_obj component uses `profile` (default: spec §3.1 UTF-8 key
 * order). Pass LEGACY_RECEIPT_CANONICAL_PROFILE only to check a historical
 * TypeScript receipt.
 */
export function computeFingerprintInput(
  receipt: Record<string, unknown>,
  profile: ReceiptCanonicalProfile = RECEIPT_CANONICAL_PROFILE,
): string {
  // Writer convention (unchanged): expanded check fields when any check has a
  // triggered_by key, including an explicit null (spec §4.3.1).
  return fingerprintInputWith(receipt, profile, "key_present");
}

/**
 * Spec §4.3 check-field selection rules. "non_null": expanded set iff some
 * check has a non-null triggered_by (spec rule; Python SDK). "key_present":
 * expanded set iff some check has a triggered_by key, even null (TypeScript
 * SDK writer through 1.6.0). They differ only when
 * checksTriggerSelectionAmbiguous() holds.
 */
type ChecksSelectionRule = "key_present" | "non_null";

/**
 * True when the spec §4.3 check-field selection is ambiguous: no check has a
 * non-null triggered_by and at least one has an explicit `triggered_by: null`.
 * Malformed `checks` are never ambiguous.
 */
export function checksTriggerSelectionAmbiguous(receipt: Record<string, unknown>): boolean {
  const checks = receipt.checks;
  if (!Array.isArray(checks)) return false;
  let explicitNull = false;
  for (const c of checks) {
    if (c === null || typeof c !== "object" || Array.isArray(c)) return false;
    const check = c as Record<string, unknown>;
    if (check.triggered_by === undefined) continue; // omitted
    if (check.triggered_by !== null) return false;
    explicitNull = true;
  }
  return explicitNull;
}

/**
 * Verifier-only (spec §4.3.1): the fingerprint pair under the non-null
 * selection rule, under `profile`, ONLY for a receipt where
 * checksTriggerSelectionAmbiguous() holds; null otherwise. No other formula
 * variant is produced. Writers never call this.
 */
export function computeNullTriggerNonNullFingerprints(
  receipt: Record<string, unknown>,
  profile: ReceiptCanonicalProfile = RECEIPT_CANONICAL_PROFILE,
): { receipt_fingerprint: string; full_fingerprint: string } | null {
  if (!checksTriggerSelectionAmbiguous(receipt)) return null;
  const input = fingerprintInputWith(receipt, profile, "non_null");
  return {
    receipt_fingerprint: hashContent(input, 16),
    full_fingerprint: hashContent(input, 64),
  };
}

function fingerprintInputWith(
  receipt: Record<string, unknown>,
  profile: ReceiptCanonicalProfile,
  checksRule: ChecksSelectionRule,
): string {
  const hashObj = (obj: unknown): string => hashReceiptObj(obj, profile);
  const correlationId = (receipt.correlation_id as string) ?? "";

  // Bug #4: correlation_id must not contain pipe character (matches Python ValueError)
  if (correlationId.includes("|")) {
    throw new Error(
      `correlation_id must not contain '|' character: ${correlationId}`,
    );
  }

  const contextHash = (receipt.context_hash as string) ?? "";
  const outputHash = (receipt.output_hash as string) ?? "";
  const checksVersion = (receipt.checks_version as string) ?? "";

  // checks_hash — optional fields default to null (not undefined) to match Python's None serialization
  const checks = (receipt.checks as Record<string, unknown>[]) ?? [];
  const hasEnforcementFields = checksRule === "non_null"
    ? checks.some((c) => c.triggered_by !== undefined && c.triggered_by !== null)
    : checks.some((c) => c.triggered_by !== undefined);
  let checksData: Record<string, unknown>[];
  if (hasEnforcementFields) {
    checksData = checks.map((c) => ({
      check_id: c.check_id ?? "",
      passed: c.passed,
      severity: c.severity ?? "",
      evidence: c.evidence ?? null,
      triggered_by: c.triggered_by ?? null,
      enforcement_level: c.enforcement_level ?? null,
      check_impl: c.check_impl ?? null,
      replayable: c.replayable ?? null,
    }));
  } else {
    checksData = checks.map((c) => ({
      check_id: c.check_id ?? "",
      passed: c.passed,
      severity: c.severity ?? "",
      evidence: c.evidence ?? null,
    }));
  }
  const checksHash = checksData.length > 0 ? hashObj(checksData) : EMPTY_HASH;

  // constitution_hash (strip constitution_approval)
  const constitutionRef = receipt.constitution_ref as Record<string, unknown> | undefined;
  let constitutionHash: string;
  if (constitutionRef) {
    const stripped: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(constitutionRef)) {
      if (k !== "constitution_approval") stripped[k] = v;
    }
    constitutionHash = hashObj(stripped);
  } else {
    constitutionHash = EMPTY_HASH;
  }

  // Python treats [] and {} as falsy; match that behavior for fields 5-12.
  const isTruthy = (v: unknown): boolean => {
    if (!v) return false;
    if (Array.isArray(v)) return v.length > 0;
    if (typeof v === "object") return Object.keys(v as Record<string, unknown>).length > 0;
    return true;
  };

  const enforcement = receipt.enforcement as Record<string, unknown> | undefined;
  const enforcementHash = isTruthy(enforcement) ? hashObj(enforcement) : EMPTY_HASH;

  const coverage = receipt.evaluation_coverage as Record<string, unknown> | undefined;
  const coverageHash = isTruthy(coverage) ? hashObj(coverage) : EMPTY_HASH;

  const authority = receipt.authority_decisions as unknown[] | undefined;
  const authorityHash = isTruthy(authority) ? hashObj(authority) : EMPTY_HASH;

  const escalation = receipt.escalation_events as unknown[] | undefined;
  const escalationHash = isTruthy(escalation) ? hashObj(escalation) : EMPTY_HASH;

  const trust = receipt.source_trust_evaluations as unknown[] | undefined;
  const trustHash = isTruthy(trust) ? hashObj(trust) : EMPTY_HASH;

  const extensions = receipt.extensions as Record<string, unknown> | undefined;
  const extensionsHash = isTruthy(extensions) ? hashObj(extensions) : EMPTY_HASH;

  // Field 13: parent_receipts_hash — explicit null check ([] ≠ null)
  const parentReceipts = receipt.parent_receipts as string[] | null | undefined;
  const parentReceiptsHash = parentReceipts != null ? hashObj(parentReceipts) : EMPTY_HASH;

  // Field 14: workflow_id_hash
  const workflowId = receipt.workflow_id as string | null | undefined;
  const workflowIdHash = workflowId != null ? hashContent(workflowId, 64) : EMPTY_HASH;

  // Fingerprint dispatch: most-specific branch first
  const cv = parseInt(checksVersion, 10);

  // 21-field fingerprint for checks_version >= 10 (v1.5, SAN-370)
  // Field 21: agent_identity_hash = hashObj(agent_identity)
  if (!isNaN(cv) && cv >= 10) {
    const toolName = (receipt.tool_name as string) ?? "";
    if (!toolName) return ""; // mirror Python: missing tool_name -> empty fingerprint
    const toolNameHash = hashContent(toolName, 64);
    const agentModel = receipt.agent_model as string | null | undefined;
    const agentModelHash = agentModel ? hashContent(agentModel, 64) : EMPTY_HASH;
    const agentModelProvider = receipt.agent_model_provider as string | null | undefined;
    const agentModelProviderHash = agentModelProvider ? hashContent(agentModelProvider, 64) : EMPTY_HASH;
    const agentModelVersion = receipt.agent_model_version as string | null | undefined;
    const agentModelVersionHash = agentModelVersion ? hashContent(agentModelVersion, 64) : EMPTY_HASH;
    const enforcementSurface = (receipt.enforcement_surface as string) ?? "";
    const invariantsScope = (receipt.invariants_scope as string) ?? "";
    if (!enforcementSurface || !invariantsScope) return "";
    const enforcementSurfaceHash = hashContent(enforcementSurface, 64);
    const invariantsScopeHash = hashContent(invariantsScope, 64);
    const agentIdentity = receipt.agent_identity as Record<string, unknown> | undefined;
    if (!agentIdentity) return ""; // cv=10 requires agent_identity
    const agentIdentityHash = hashObj(agentIdentity);
    return [
      correlationId, contextHash, outputHash, checksVersion,
      checksHash, constitutionHash, enforcementHash, coverageHash,
      authorityHash, escalationHash, trustHash, extensionsHash,
      parentReceiptsHash, workflowIdHash,
      enforcementSurfaceHash, invariantsScopeHash,
      toolNameHash, agentModelHash,
      agentModelProviderHash, agentModelVersionHash,
      agentIdentityHash,
    ].join("|");
  }

  // 20-field fingerprint for checks_version >= 9 (v1.4, SAN-222)
  // Fields 17-20: tool_name, agent_model, agent_model_provider, agent_model_version hashes
  if (!isNaN(cv) && cv >= 9) {
    const toolName = (receipt.tool_name as string) ?? "";
    const toolNameHash = toolName ? hashContent(toolName, 64) : EMPTY_HASH;

    const agentModel = receipt.agent_model as string | null | undefined;
    const agentModelHash = agentModel ? hashContent(agentModel, 64) : EMPTY_HASH;

    const agentModelProvider = receipt.agent_model_provider as string | null | undefined;
    const agentModelProviderHash = agentModelProvider ? hashContent(agentModelProvider, 64) : EMPTY_HASH;

    const agentModelVersion = receipt.agent_model_version as string | null | undefined;
    const agentModelVersionHash = agentModelVersion ? hashContent(agentModelVersion, 64) : EMPTY_HASH;

    const enforcementSurfaceRaw9 = (receipt.enforcement_surface as string) ?? "";
    const invariantsScopeRaw9    = (receipt.invariants_scope as string) ?? "";
    const enforcementSurfaceHash9 = hashContent(enforcementSurfaceRaw9, 64);
    const invariantsScopeHash9    = hashContent(invariantsScopeRaw9, 64);

    return [
      correlationId,
      contextHash,
      outputHash,
      checksVersion,
      checksHash,
      constitutionHash,
      enforcementHash,
      coverageHash,
      authorityHash,
      escalationHash,
      trustHash,
      extensionsHash,
      parentReceiptsHash,
      workflowIdHash,
      enforcementSurfaceHash9,
      invariantsScopeHash9,
      toolNameHash,
      agentModelHash,
      agentModelProviderHash,
      agentModelVersionHash,
    ].join("|");
  }

  // 12-field fingerprint for checks_version < 6 (backward compat with pre-v1.0 receipts)
  const cvInt = parseInt(checksVersion, 10);
  if (!isNaN(cvInt) && cvInt < 6) {
    return [
      correlationId,
      contextHash,
      outputHash,
      checksVersion,
      checksHash,
      constitutionHash,
      enforcementHash,
      coverageHash,
      authorityHash,
      escalationHash,
      trustHash,
      extensionsHash,
    ].join("|");
  }

  // 14-field fingerprint for 6 <= checks_version < 8
  if (!isNaN(cvInt) && cvInt < 8) {
    return [
      correlationId,
      contextHash,
      outputHash,
      checksVersion,
      checksHash,
      constitutionHash,
      enforcementHash,
      coverageHash,
      authorityHash,
      escalationHash,
      trustHash,
      extensionsHash,
      parentReceiptsHash,
      workflowIdHash,
    ].join("|");
  }

  // 16-field fingerprint for checks_version >= 8 (v1.3, SAN-213)
  // Fields 15-16: enforcement_surface and invariants_scope participate in the
  // fingerprint as hash_text(value). When the receipt is missing these fields
  // (cv >= 8 but field absent), fall back to "" so computeFingerprintInput
  // never throws. The verifier's checkSchema catches the missing-field defect
  // separately; this fallback ensures verifyReceipt can collect ALL independent
  // errors instead of short-circuiting on a throw. The resulting fingerprint
  // mismatch (hash("") != hash(expected)) loudly surfaces the problem at the
  // fingerprint check too.
  const enforcementSurfaceRaw =
      (receipt.enforcement_surface as string) ?? "";
  const invariantsScopeRaw =
      (receipt.invariants_scope as string) ?? "";
  const enforcementSurfaceHash = hashContent(enforcementSurfaceRaw, 64);
  const invariantsScopeHash    = hashContent(invariantsScopeRaw, 64);

  return [
    correlationId,
    contextHash,
    outputHash,
    checksVersion,
    checksHash,
    constitutionHash,
    enforcementHash,
    coverageHash,
    authorityHash,
    escalationHash,
    trustHash,
    extensionsHash,
    parentReceiptsHash,
    workflowIdHash,
    enforcementSurfaceHash,
    invariantsScopeHash,
  ].join("|");
}

/**
 * Compute the receipt fingerprint (16-hex) and full fingerprint (64-hex).
 * Both come from one fingerprint input under one canonical `profile`.
 */
export function computeFingerprints(
  receipt: Record<string, unknown>,
  profile: ReceiptCanonicalProfile = RECEIPT_CANONICAL_PROFILE,
): {
  receipt_fingerprint: string;
  full_fingerprint: string;
} {
  const input = computeFingerprintInput(receipt, profile);
  return {
    receipt_fingerprint: hashContent(input, 16),
    full_fingerprint: hashContent(input, 64),
  };
}

/**
 * Recompute context_hash / output_hash from the receipt's own inputs /
 * outputs under one canonical `profile`. A digest is null when the receipt
 * carries no such content (falsy inputs / outputs). Shared by the verifier
 * and by signReceipt's profile selection.
 */
export function computeContentHashes(
  receipt: Record<string, unknown>,
  profile: ReceiptCanonicalProfile = RECEIPT_CANONICAL_PROFILE,
): { context_hash: string | null; output_hash: string | null } {
  const inputs = receipt.inputs;
  const outputs = receipt.outputs;
  const context_hash = inputs ? hashReceiptObj(inputs, profile) : null;
  const output_hash = outputs ? hashReceiptObj(outputs, profile) : null;
  return { context_hash, output_hash };
}

// ── Receipt signing ──────────────────────────────────────────────────

type ReceiptCommitments = ReturnType<typeof computeFingerprints> &
  ReturnType<typeof computeContentHashes>;

function commitmentsUnder(
  receipt: Record<string, unknown>,
  profile: ReceiptCanonicalProfile,
): ReceiptCommitments | null {
  try {
    return { ...computeFingerprints(receipt, profile), ...computeContentHashes(receipt, profile) };
  } catch {
    // Not computable under this profile (e.g. a property name that is not
    // valid Unicode has no §3.1 order), so this profile has no evidence to
    // match. Nothing is selected because of the failure: legacy is chosen
    // only on a positive match of its own computed commitments, and when no
    // legacy match exists signReceipt runs the normal §3.1 path, which raises
    // exactly what it raised before.
    return null;
  }
}

/**
 * True when `c` reproduces the receipt's stored commitments. Fingerprints
 * must match exactly (same rule as the verifier: short always, full when
 * present). A content digest counts only when it distinguishes the two
 * profiles (`other` computes a different value, or cannot compute one):
 * a digest both profiles agree on carries no evidence for either, and for a
 * stripped hashes_only receipt it is not recomputable at all. Its integrity
 * is the verifier's concern; it is still bound by the fingerprint.
 */
function commitmentsFit(
  receipt: Record<string, unknown>,
  c: ReceiptCommitments,
  other: ReceiptCommitments | null,
): boolean {
  if (c.receipt_fingerprint !== String(receipt.receipt_fingerprint ?? "")) return false;
  const full = String(receipt.full_fingerprint ?? "");
  if (full && c.full_fingerprint !== full) return false;
  for (const field of ["context_hash", "output_hash"] as const) {
    const computed = c[field];
    const stored = String(receipt[field] ?? "");
    if (computed === null || !stored) continue;
    if (other !== null && other[field] === computed) continue;
    if (computed !== stored) return false;
  }
  return true;
}

/**
 * Canonical profile under which signReceipt signs `receipt`.
 *
 * Always spec §3.1, except for an existing receipt whose fingerprints and
 * profile-distinguishing content digests were written by an earlier
 * TypeScript release in the legacy UTF-16 key order and do not fit §3.1.
 * Re-signing such a receipt (e.g. with a new key) keeps its receipt_id,
 * hashes and fingerprints, so the signature must cover the same byte order
 * or the result would be an unverifiable mixed-profile receipt. Brand-new
 * receipts (generateReceipt) always fit §3.1. The choice is made only from
 * recomputed evidence -- never from tool_name, signed_by or any other label
 * -- and there is no caller-selectable legacy mode.
 */
function signingProfileFor(receipt: Record<string, unknown>): ReceiptCanonicalProfile {
  // Identical bytes under both profiles: nothing to choose.
  if (!receiptKeyOrderDiverges(receipt)) return RECEIPT_CANONICAL_PROFILE;
  const legacy = commitmentsUnder(receipt, LEGACY_RECEIPT_CANONICAL_PROFILE);
  if (legacy === null) return RECEIPT_CANONICAL_PROFILE;
  const current = commitmentsUnder(receipt, RECEIPT_CANONICAL_PROFILE);
  if (current !== null && commitmentsFit(receipt, current, legacy)) return RECEIPT_CANONICAL_PROFILE;
  return commitmentsFit(receipt, legacy, current)
    ? LEGACY_RECEIPT_CANONICAL_PROFILE
    : RECEIPT_CANONICAL_PROFILE;
}

/**
 * Sign a receipt dict and add receipt_signature block.
 *
 * The signing material is the canonical JSON of the entire receipt
 * with receipt_signature.signature set to "" (placeholder), in spec §3.1
 * key order. The receipt's existing content is never modified. The one
 * exception to §3.1: re-signing an unchanged historical TypeScript receipt
 * whose hashes and fingerprints are in the legacy UTF-16 key order signs
 * that same order, so the receipt stays single-profile and verifiable (see
 * signingProfileFor).
 *
 * Throws RangeError (receipt left unchanged) when any number is outside
 * -(2^53 - 1)..2^53 - 1; see assertReceiptIntegersInteroperable.
 */
export function signReceipt(
  receipt: Record<string, unknown>,
  privateKey: KeyObject,
  signedBy: string,
): Record<string, unknown> {
  // Refuse non-Ed25519 keys before deriving a key_id or stamping the
  // receipt_sig_v1 scheme; the receipt is left untouched.
  assertEd25519Key(privateKey, "private", "Receipt signing key");
  const keyId = getKeyId(privateKey);

  const sigBlock: ReceiptSignature = {
    signature: "",  // placeholder — excluded from signing
    key_id: keyId,
    signed_by: signedBy,
    signed_at: new Date().toISOString(),
    scheme: "receipt_sig_v1",
  };

  // Create signable copy with placeholder signature
  const signable = structuredClone(receipt);
  signable.receipt_signature = sigBlock;
  const sanitized = sanitizeForSigning(signable) as Record<string, unknown>;
  // No receipt signature over numbers another SDK cannot read exactly.
  assertReceiptIntegersInteroperable(sanitized);
  const canonical = canonicalizeReceipt(sanitized, signingProfileFor(sanitized));
  const data = Buffer.from(canonical, "utf-8");

  // Sign and replace placeholder
  const signatureB64 = sign(data, privateKey);
  sigBlock.signature = signatureB64;

  receipt.receipt_signature = sigBlock;
  return receipt;
}

// ── Invariants scope derivation (SAN-863) ────────────────────────────

/**
 * Statuses that mean a declared invariant's rule did NOT run, for coverage
 * purposes (spec 2.16.2). Python's non-evaluated set is {NOT_CHECKED,
 * ERRORED}; TS's built-in invariant runners (invariants.ts) also emit
 * UNKNOWN_TYPE (rule type undetectable/unrecognized) and UNSAFE_PATTERN
 * (regex rejected before evaluation, fail-closed ReDoS guard) -- both mean
 * the rule never ran. Copying Python's narrower set would be wrong for TS.
 *
 * Coverage (did the rule run) and outcome (passed/failed) are orthogonal:
 * three of these four statuses carry passed: false, which is an existing,
 * separate enforcement concern this derivation does not touch or change.
 */
const NOT_EVALUATED_STATUSES = new Set([
  "NOT_CHECKED",
  "ERRORED",
  "UNKNOWN_TYPE",
  "UNSAFE_PATTERN",
]);

/**
 * True when a check's status indicates its declared rule actually executed.
 * status may be undefined, null, or a string -- only membership in the
 * not-evaluated set counts as "did not run". undefined and null both mean
 * "ran and produced a normal result" (sanna-openclaw's in-process regex_deny
 * re-evaluation sets status = null on its pass path; the built-in runners in
 * invariants.ts leave status undefined on their pass/fail paths). Any other
 * unrecognized string is also treated as evaluated -- the not-evaluated set
 * is an explicit allow-list, not a deny-list, so an unknown future status
 * never silently loses coverage. Never key on `status === undefined` alone.
 */
function wasInvariantEvaluated(status: unknown): boolean {
  if (status === undefined || status === null) return true;
  return !NOT_EVALUATED_STATUSES.has(String(status));
}

interface InvariantsScopeDerivation {
  scope: string;
  coverageExtension: Record<string, unknown> | null;
}

/**
 * Derive invariants_scope and, when limited, a com.sanna.coverage extension
 * from what actually executed (SAN-863). Mirrors the SEMANTICS of Python's
 * `_derive_invariants_scope` (sanna-repo/src/sanna/middleware.py) with TS's
 * wider not-evaluated status vocabulary (see NOT_EVALUATED_STATUSES above).
 *
 * Assurance metadata must be DERIVED from observed execution, never supplied
 * by the party being assured (spec 2.16.2). A caller-declared scope may only
 * LOWER the claim, never raise it:
 * - Any explicit value other than undefined/null/"full" (i.e. "authority_only"
 *   or "none") is a caller-asserted floor describing a receipt where invariant
 *   evaluation does not occur by design. Honored unchanged -- never upgraded,
 *   never re-derived, and never contradicted even when checks disagree (those
 *   values understate coverage, which is the conservative direction; a
 *   verifier-side rule covers the contradiction case).
 * - undefined/null/"full" is derived from observed execution: every invariant
 *   DECLARED must have produced an executed check entry (status not in the
 *   not-evaluated set), or the claim is downgraded to "limited".
 *
 * declaredInvariantIds should be the invariant IDs from the loaded
 * constitution -- the true source of what was declared. When omitted, falls
 * back to the invariant IDs that appear anywhere in checks (via
 * triggered_by) -- an imperfect proxy; a separate ticket tracks threading
 * the true declared set through the non-decorator (gateway/mcp-server)
 * surfaces.
 */
function deriveInvariantsScope(
  requestedScope: string | null | undefined,
  checks: CheckResult[],
  declaredInvariantIds?: string[],
): InvariantsScopeDerivation {
  if (requestedScope !== undefined && requestedScope !== null && requestedScope !== "full") {
    return { scope: requestedScope, coverageExtension: null };
  }

  const idsInResults = new Set<string>();
  for (const c of checks) {
    if (c.triggered_by !== undefined && c.triggered_by !== null) {
      idsInResults.add(c.triggered_by);
    }
  }
  const declaredIds = declaredInvariantIds !== undefined
    ? new Set(declaredInvariantIds)
    : idsInResults;

  const executedIds = new Set<string>();
  const statusById = new Map<string, unknown>();
  for (const c of checks) {
    if (c.triggered_by === undefined || c.triggered_by === null) continue;
    statusById.set(c.triggered_by, c.status);
    if (wasInvariantEvaluated(c.status)) {
      executedIds.add(c.triggered_by);
    }
  }

  const missing = [...declaredIds].filter((id) => !executedIds.has(id));
  if (missing.length === 0) {
    return { scope: "full", coverageExtension: null };
  }

  const skipped = missing
    .map((id) => ({
      id,
      reason: statusById.has(id) ? String(statusById.get(id)) : "DROPPED",
    }))
    .sort((a, b) => a.id.localeCompare(b.id));

  return {
    scope: "limited",
    coverageExtension: {
      "com.sanna.coverage": {
        invariants_declared: declaredIds.size,
        invariants_executed: executedIds.size,
        skipped,
      },
    },
  };
}

// ── Receipt generation ───────────────────────────────────────────────

export interface ReceiptParams {
  correlation_id: string;
  inputs: Record<string, unknown>;
  outputs: Record<string, unknown>;
  checks: CheckResult[];
  status?: string;
  tool_version?: string;
  constitution_ref?: Record<string, unknown>;
  enforcement?: Record<string, unknown>;
  evaluation_coverage?: Record<string, unknown>;
  authority_decisions?: Record<string, unknown>[];
  escalation_events?: Record<string, unknown>[];
  source_trust_evaluations?: Record<string, unknown>[];
  extensions?: Record<string, unknown>;
  parent_receipts?: string[] | null;
  workflow_id?: string | null;
  enforcementSurface?: string;
  invariantsScope?: string;
  /** Invariant IDs declared by the loaded constitution, used to derive
   *  invariants_scope from observed execution (SAN-863). See
   *  deriveInvariantsScope for the fallback when omitted. */
  declaredInvariantIds?: string[];
  content_mode?: ContentMode;
  content_mode_source?: string | null;
  event_type?: string | null;
  context_limitation?: string | null;
  input_hash?: string | null;
  reasoning_hash?: string | null;
  action_hash?: string | null;
  assurance?: "full" | "partial" | null;
  tool_name?: string;       // defaults to TOOL_NAME if not provided
  agent_model?: string | null;
  agent_model_provider?: string | null;
  agent_model_version?: string | null;
  agent_identity?: Record<string, unknown>;
}

/**
 * Generate a complete receipt from parameters.
 * Computes hashes, fingerprints, UUID, and status.
 */
export function generateReceipt(params: ReceiptParams): Receipt {
  if (params.correlation_id.includes("|")) {
    throw new Error(
      `correlation_id must not contain '|' character: ${params.correlation_id}`,
    );
  }
  // Every receipt field comes from params; all SDKs must read its numbers exactly.
  assertReceiptIntegersInteroperable(params);

  const contextHash = hashReceiptObj(params.inputs, RECEIPT_CANONICAL_PROFILE);
  const outputHash = hashReceiptObj(params.outputs, RECEIPT_CANONICAL_PROFILE);

  const checksPassed = params.checks.filter((c) => c.passed).length;
  const checksFailed = params.checks.filter((c) => !c.passed).length;

  // Compute status if not provided
  let status = params.status;
  if (!status) {
    const FAIL_SEVERITIES = new Set(["critical", "high"]);
    const WARN_SEVERITIES = new Set(["warning", "medium", "low"]);
    const hasCriticalFail = params.checks.some(
      (c) => !c.passed && FAIL_SEVERITIES.has(c.severity),
    );
    const hasWarnFail = params.checks.some(
      (c) => !c.passed && WARN_SEVERITIES.has(c.severity),
    );
    if (hasCriticalFail) status = "FAIL";
    else if (hasWarnFail) status = "WARN";
    else status = "PASS";
  }

  // SAN-213 v1.3: 4-action enforcement override (mirrors Python receipt.py:678-692).
  // Receipt status cannot contradict enforcement.action: a receipt with action="halted"
  // but status="PASS" would misrepresent reality. Override only fires when computed
  // status is PASS — receipts whose checks already produced WARN/FAIL are left alone
  // (verifier in 3C provides the cross-field consistency check).
  if (params.enforcement) {
    const enforcementAction = (params.enforcement as Record<string, unknown>).action as string | undefined;
    if (status === "PASS") {
      if (enforcementAction === "halted") {
        status = "FAIL";
      } else if (enforcementAction === "warned") {
        status = "WARN";
      } else if (enforcementAction === "escalated") {
        status = "WARN";
      }
      // "allowed" → PASS, no change needed
    }
  }

  // SAN-370: cv-dispatch on agent_identity presence (Issue Y design lock)
  let _cv_emit: string;
  let _sv_emit: string;
  if (params.agent_identity != null) {  // != covers both null and undefined; mirrors Python `is not None`
    if (!params.agent_identity.agent_session_id || typeof params.agent_identity.agent_session_id !== "string") {
      throw new Error("agent_identity must include agent_session_id at cv=10 (spec Section 2.19)");
    }
    _cv_emit = "10";
    _sv_emit = "1.5";
  } else {
    // Legacy library middleware path: emit cv=9 receipt (spec Section 2.19 line 781-782)
    _cv_emit = "9";
    _sv_emit = "1.4";
  }

  const receiptBase: Record<string, unknown> = {
    spec_version: _sv_emit,
    tool_version: params.tool_version ?? TOOL_VERSION,
    checks_version: _cv_emit,
    receipt_id: randomUUID(),
    correlation_id: params.correlation_id,
    timestamp: new Date().toISOString(),
    inputs: params.inputs,
    outputs: params.outputs,
    context_hash: contextHash,
    output_hash: outputHash,
    checks: params.checks,
    checks_passed: checksPassed,
    checks_failed: checksFailed,
    status,
  };

  // Chaining fields (participate in fingerprint)
  if (params.parent_receipts != null) receiptBase.parent_receipts = params.parent_receipts;
  if (params.workflow_id != null) receiptBase.workflow_id = params.workflow_id;

  // Optional fields
  if (params.constitution_ref) receiptBase.constitution_ref = params.constitution_ref;
  if (params.enforcement) receiptBase.enforcement = params.enforcement;
  if (params.evaluation_coverage) receiptBase.evaluation_coverage = params.evaluation_coverage;
  if (params.authority_decisions) receiptBase.authority_decisions = params.authority_decisions;
  if (params.escalation_events) receiptBase.escalation_events = params.escalation_events;
  if (params.source_trust_evaluations) receiptBase.source_trust_evaluations = params.source_trust_evaluations;
  if (params.extensions) receiptBase.extensions = params.extensions;

  // v1.3 required top-level fields (participate in fingerprint at
  // positions 15-16).
  receiptBase.enforcement_surface = params.enforcementSurface ?? "middleware";

  // SAN-863: derive invariants_scope from observed execution rather than
  // defaulting to the flattering "full" -- see deriveInvariantsScope above.
  // Must run, and the coverage extension must be merged, BEFORE
  // computeFingerprints below: both invariants_scope (field 16) and
  // extensions (field 12) participate in the fingerprint and signature.
  const { scope: derivedInvariantsScope, coverageExtension } = deriveInvariantsScope(
    params.invariantsScope,
    params.checks,
    params.declaredInvariantIds,
  );
  receiptBase.invariants_scope = derivedInvariantsScope;
  if (coverageExtension) {
    receiptBase.extensions = {
      ...(receiptBase.extensions as Record<string, unknown> | undefined),
      ...coverageExtension,
    };
  }

  // v1.4 fields (participate in fingerprint at positions 17-20)
  receiptBase.tool_name = params.tool_name ?? TOOL_NAME;
  // agent_model fields: omit when undefined; emit null when explicitly null
  if (params.agent_model !== undefined) receiptBase.agent_model = params.agent_model;
  if (params.agent_model_provider !== undefined) receiptBase.agent_model_provider = params.agent_model_provider;
  if (params.agent_model_version !== undefined) receiptBase.agent_model_version = params.agent_model_version;

  // v1.5 field (participates in fingerprint at position 21; absent for cv=9)
  if (_cv_emit === "10") receiptBase.agent_identity = params.agent_identity;

  // Metadata fields (do NOT participate in fingerprint)
  if (params.content_mode != null) receiptBase.content_mode = params.content_mode;
  if (params.content_mode_source != null) receiptBase.content_mode_source = params.content_mode_source;
  if (params.event_type !== undefined) receiptBase.event_type = params.event_type;
  if (params.context_limitation !== undefined) receiptBase.context_limitation = params.context_limitation;
  if (params.input_hash !== undefined) receiptBase.input_hash = params.input_hash;
  if (params.reasoning_hash !== undefined) receiptBase.reasoning_hash = params.reasoning_hash;
  if (params.action_hash !== undefined) receiptBase.action_hash = params.action_hash;
  if (params.assurance !== undefined) receiptBase.assurance = params.assurance;

  // Compute fingerprints
  const { receipt_fingerprint, full_fingerprint } = computeFingerprints(receiptBase);
  receiptBase.receipt_fingerprint = receipt_fingerprint;
  receiptBase.full_fingerprint = full_fingerprint;

  return receiptBase as unknown as Receipt;
}
