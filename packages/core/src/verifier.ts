/**
 * Sanna Protocol — Receipt verifier
 *
 * Verifies receipt integrity: schema, signature, fingerprint, and consistency.
 * See Sanna specification v1.0, Sections 2, 4, and 5.
 */

import type { KeyObject } from "node:crypto";

import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";

import receiptSchema from "../../../spec/schemas/receipt.schema.json";

import {
  LEGACY_RECEIPT_CANONICAL_PROFILE,
  RECEIPT_CANONICAL_PROFILE,
  canonicalizeReceipt,
  hashReceiptObj,
  receiptKeyOrderDiverges,
} from "./hashing.js";
import type { ReceiptCanonicalProfile } from "./hashing.js";
import {
  verify,
  getKeyId,
  sanitizeForSigning,
  describeEd25519KeyProblem,
  isStandardPaddedBase64,
} from "./crypto.js";
import {
  checksTriggerSelectionAmbiguous,
  computeContentHashes,
  computeFingerprints,
  computeNullTriggerNonNullFingerprints,
} from "./receipt.js";
import type { VerificationResult, VerifyReceiptOptions, Check } from "./types.js";
import {
  verifySessionManifestReceipt,
  verifyInvocationAnomalyReceipt,
  VALID_ANOMALY_EVENT_TYPES,
  isExactRedactionMarker,
  anomalyQueryIsTreated,
  protectedEventRetainedPaths,
  CROSS_RECEIPT_CHECK_NAMES,
} from "./verifier-manifest.js";

// ── Regex patterns ───────────────────────────────────────────────────

const UUID_V4_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const HEX64_RE = /^[a-f0-9]{64}$/;
const HEX16_RE = /^[a-f0-9]{16}$/;

const NON_EVALUATED = new Set(["NOT_CHECKED", "ERRORED"]);

// ── ajv validator (lazy singleton) ───────────────────────────────────

// Compiled once on first use; reused for all subsequent validations.
// Catches conditional allOf rules (B1/B2/A1/A3/B3/B4/MODIFY/R1/R2) that
// the hand-rolled checks below do not cover.
//
// SAN-873: the schema is imported at build time (not read from disk at
// runtime) so it is bundled into dist/index.js and dist/index.cjs by
// tsup/esbuild. Previously this loaded receipt.schema.json via
// readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), ...)),
// which only worked inside this repo tree (the spec submodule is not
// shipped in the published tarball -- packages/core/package.json `files`
// only lists dist/README.md/LICENSE) and additionally threw in the CJS
// build because tsup shims import.meta as {} for CJS output, making
// import.meta.url undefined and fileURLToPath(undefined) throw.
//
// `any` casts mirror the test pattern (ajv as any) to satisfy the DTS
// builder -- Ajv2020/addFormats types don't satisfy TS2020's constructor
// constraint when resolved via Node16 moduleResolution.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type AjvValidateFn = ((data: unknown) => boolean) & { errors?: any[] | null };

// One cached Ajv instance (formats enabled) shared by both compiled validators.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
let _ajv: any = null;
let _ajvValidate: AjvValidateFn | null = null;
let _ajvFullValidate: AjvValidateFn | null = null;

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function getAjv(): any {
  if (_ajv) return _ajv;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const ajv = new (Ajv2020 as any)({ allErrors: true, strict: false });
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  (addFormats as any)(ajv);
  _ajv = ajv;
  return ajv;
}

/**
 * Full pinned receipt schema (embedded receipt.schema.json: every property,
 * required field, pattern, enum -- including the registered tool_name values
 * -- format and the checks_version-conditional allOf rules), compiled once.
 * Used only on the strict path (`verifyReceipt(..., { strict: true })`, i.e.
 * `sanna verify --strict` / `sanna-verify --strict`). The default path keeps
 * the conditional-only validator below.
 */
function getFullSchemaValidator(): AjvValidateFn {
  if (_ajvFullValidate) return _ajvFullValidate;
  _ajvFullValidate = getAjv().compile(receiptSchema) as AjvValidateFn;
  return _ajvFullValidate;
}

function getAjvValidator(): AjvValidateFn {
  if (_ajvValidate) return _ajvValidate;
  const fullSchema = receiptSchema as { allOf?: unknown[] };
  // Compile ONLY the allOf conditional rules, not the full property/required
  // definitions. The hand-rolled checks above already cover unconditional
  // required-field rules; running the full schema would duplicate those with
  // different error messages and break existing test fixtures that omit optional
  // fields (e.g. CheckResult.name). The allOf rules have no $ref/$defs
  // dependencies so they extract cleanly.
  const conditionalSchema = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "allOf": fullSchema.allOf ?? [],
  };
  _ajvValidate = getAjv().compile(conditionalSchema) as AjvValidateFn;
  return _ajvValidate;
}

// ── Individual checks ────────────────────────────────────────────────

function checkSchema(receipt: Record<string, unknown>, strict = false): string[] {
  const errors: string[] = [];
  const required = [
    "spec_version", "checks_version", "receipt_id",
    "receipt_fingerprint", "full_fingerprint", "correlation_id",
    "timestamp", "inputs", "outputs", "context_hash", "output_hash",
    "checks", "checks_passed", "checks_failed", "status",
  ];
  for (const field of required) {
    if (!(field in receipt)) errors.push(`Missing required field: ${field}`);
  }

  // v1.5+ minimum-required-fields assertion (SAN-370).
  // When checks_version >= 10, agent_identity + agent_session_id are required.
  // Error message text must match Python byte-for-byte for cross-SDK
  // debugging consistency.
  const cvStr = String(receipt.checks_version ?? "");
  const cvInt = parseInt(cvStr, 10);

  if (!isNaN(cvInt) && cvInt >= 10) {
    const agentIdentity = receipt.agent_identity as Record<string, unknown> | undefined;
    if (!agentIdentity) {
      errors.push("v1.5+ receipt (checks_version >= 10) is missing required field: agent_identity");
    } else if (!agentIdentity.agent_session_id) {
      errors.push("v1.5+ receipt agent_identity missing required sub-field: agent_session_id");
    }
  }

  // v1.4+ minimum-required-fields assertion (SAN-222).
  // When checks_version >= 9, tool_name is required.
  if (!isNaN(cvInt) && cvInt >= 9) {
    if (!receipt.tool_name) {
      errors.push(
        "v1.4+ receipt (checks_version >= 9) is missing required field: tool_name",
      );
    }
  }

  // v1.3+ minimum-required-fields assertion (SAN-213).
  // Mirror of Python verify.py:900-919. When checks_version >= 8,
  // enforcement_surface and invariants_scope are required fields.
  // Error message text must match Python byte-for-byte for cross-SDK
  // debugging consistency.
  const cvIntForV13Check = cvInt;
  if (!isNaN(cvIntForV13Check) && cvIntForV13Check >= 8) {
    if (!receipt.enforcement_surface) {
      errors.push(
        "v1.3+ receipt (checks_version >= 8) is missing required field: enforcement_surface",
      );
    }
    if (!receipt.invariants_scope) {
      errors.push(
        "v1.3+ receipt (checks_version >= 8) is missing required field: invariants_scope",
      );
    }
  }

  // Interceptor assurance (SAN-765 / spec Section 7.3): an authority-only receipt with a top-level Receipt
  // Triad never ran reasoning checks, so assurance must be "partial". Error text MUST match Python verify.py
  // byte-for-byte (cross-SDK consistency).
  const hasTopTriad =
    typeof receipt.input_hash === "string" ||
    typeof receipt.reasoning_hash === "string" ||
    typeof receipt.action_hash === "string";
  if (receipt.invariants_scope === "authority_only" && hasTopTriad) {
    if (receipt.assurance !== "partial") {
      errors.push(
        "Authority-only receipt (invariants_scope=authority_only) with a Receipt Triad " +
          "must have assurance='partial' per spec Section 7.3 (no reasoning checks ran).",
      );
    }
  }

  // receipt_id: UUID v4
  const rid = String(receipt.receipt_id ?? "");
  if (rid && !UUID_V4_RE.test(rid)) {
    errors.push(`receipt_id invalid format: '${rid}' (expected UUID v4)`);
  }

  // Hash format checks
  const fp = String(receipt.receipt_fingerprint ?? "");
  if (fp && !HEX16_RE.test(fp)) {
    errors.push(`receipt_fingerprint invalid format: '${fp}' (expected 16 hex)`);
  }

  const ffp = String(receipt.full_fingerprint ?? "");
  if (ffp && !HEX64_RE.test(ffp)) {
    errors.push(`full_fingerprint invalid format: '${ffp}' (expected 64 hex)`);
  }

  for (const field of ["context_hash", "output_hash"]) {
    const val = String(receipt[field] ?? "");
    if (val && !HEX64_RE.test(val)) {
      errors.push(`${field} invalid format: '${val}' (expected 64 hex)`);
    }
  }

  // ── ajv conditional-rule validation (SAN-394) ───────────────────────
  // Second pass: catches B1/B2/A1/A3/B3/B4/MODIFY/R1/R2 rules that the
  // hand-rolled checks above do not cover. Verdict-level cross-SDK parity:
  // same receipts fail in both Python (jsonschema) and TS (ajv). Error
  // message text differs between libraries (expected); error presence is
  // the parity gate.
  //
  // Strict: the complete pinned schema (a superset of the allOf rules), as
  // the Python reader applies it. Its own checks_version-conditional rules
  // make it version-appropriate (e.g. tool_name required from cv 9,
  // agent_identity required at cv 10 and forbidden at cv 6-9).
  try {
    const validate = strict ? getFullSchemaValidator() : getAjvValidator();
    const valid = validate(receipt);
    if (!valid && validate.errors) {
      for (const err of validate.errors) {
        const path = err.instancePath || "/";
        const extra =
          strict && typeof err.params?.additionalProperty === "string"
            ? ` '${err.params.additionalProperty}'`
            : "";
        const msg = `Schema validation failed: ${err.message}${extra} (at ${path})`;
        // Dedup: skip if a hand-rolled check already caught a violation
        // for the same field (avoids double-reporting missing agent_identity etc.)
        const fieldName = path.split("/").pop() ?? "";
        if (!errors.some((e) => fieldName && e.includes(fieldName))) {
          errors.push(msg);
        }
      }
    }
  } catch (ajvErr) {
    // Schema compilation failure is a verifier bug, not a receipt bug.
    errors.push(`Schema validation internal error: ${String(ajvErr)}`);
  }

  return errors;
}

function checkSignature(
  receipt: Record<string, unknown>,
  publicKey: KeyObject,
  profile: ReceiptCanonicalProfile,
): string[] {
  const errors: string[] = [];
  const sigBlock = receipt.receipt_signature as Record<string, unknown> | undefined;

  if (!sigBlock) {
    errors.push("Receipt has no signature");
    return errors;
  }

  const signatureB64 = String(sigBlock.signature ?? "");
  if (!signatureB64) {
    errors.push("Receipt signature value is empty");
    return errors;
  }
  // Receipt intake: spec §5.1 standard padded Base64, ASCII whitespace only.
  if (!isStandardPaddedBase64(signatureB64)) {
    errors.push("Receipt signature is not standard padded Base64 (spec §5.1)");
    return errors;
  }

  // receipt_sig_v1 is Ed25519 only; any other key cannot verify it.
  const keyProblem = describeEd25519KeyProblem(publicKey, "any", "Receipt signature verification key");
  if (keyProblem !== null) {
    errors.push(keyProblem);
    return errors;
  }

  // Check key_id
  const expectedKeyId = getKeyId(publicKey);
  if (sigBlock.key_id !== expectedKeyId) {
    errors.push(
      `Signature key_id mismatch: got '${sigBlock.key_id}', expected '${expectedKeyId}'`,
    );
    return errors;
  }

  // Reconstruct signable form
  const signable = structuredClone(receipt);
  (signable.receipt_signature as Record<string, unknown>).signature = "";

  try {
    const sanitized = sanitizeForSigning(signable);
    const canonical = canonicalizeReceipt(sanitized, profile);
    const data = Buffer.from(canonical, "utf-8");
    const valid = verify(data, signatureB64, publicKey);
    if (!valid) {
      errors.push("Receipt signature verification FAILED — receipt may have been tampered");
    }
  } catch (e) {
    errors.push(`Signature verification error: ${e}`);
  }

  return errors;
}

/**
 * Short and full fingerprint comparison. Default path: the full fingerprint
 * is compared when the receipt stores one. Strict: both stored values must
 * be exactly (same type, same text) the recomputed ones -- an absent or
 * empty full_fingerprint is a mismatch, never a skipped comparison.
 */
function checkFingerprint(
  receipt: Record<string, unknown>,
  profile: ReceiptCanonicalProfile,
  strict = false,
): string[] {
  const errors: string[] = [];

  const { receipt_fingerprint: computed16, full_fingerprint: computed64 } =
    computeFingerprints(receipt, profile);

  const expected16 = String(receipt.receipt_fingerprint ?? "");
  const expected64 = String(receipt.full_fingerprint ?? "");

  if (checksTriggerSelectionAmbiguous(receipt)) {
    // Spec §4.3.1: every triggered_by is null or omitted and at least one is
    // an explicit null. Either supported selection rule may have been used;
    // the full fingerprint is REQUIRED and BOTH fingerprints must match one
    // rule's pair under this single profile.
    const candidates = [
      { receipt_fingerprint: computed16, full_fingerprint: computed64 },
      computeNullTriggerNonNullFingerprints(receipt, profile),
    ];
    if (
      expected64 &&
      candidates.some(
        (c) => c !== null && c.receipt_fingerprint === receipt.receipt_fingerprint && c.full_fingerprint === receipt.full_fingerprint,
      )
    ) {
      return errors;
    }
    if (!expected64) {
      errors.push(
        "full_fingerprint is required when no check has a non-null triggered_by and " +
          "at least one has an explicit null triggered_by (spec Section 4.3.1)",
      );
    }
  }

  if (computed16 !== expected16 || (strict && receipt.receipt_fingerprint !== computed16)) {
    errors.push(
      `Fingerprint mismatch: computed '${computed16}', expected '${expected16}'`,
    );
  }

  if (strict ? receipt.full_fingerprint !== computed64 : expected64 && computed64 !== expected64) {
    errors.push(
      `Full fingerprint mismatch: computed '${computed64}', expected '${expected64}'`,
    );
  }

  return errors;
}

/**
 * context_hash / output_hash recomputation. Only called when the receipt has
 * no supported, attributed content omission (gateway hashes_only stripped
 * call, or the exact interceptor content_omission declaration); those skip
 * the rehash in verifyReceipt. Default path: a digest is compared when it
 * can be recomputed and the receipt stores one. Strict: every digest must be
 * recomputable and exactly equal to the stored value -- an absent or empty
 * stored digest, or absent content, is an error.
 */
function checkContentHashes(
  receipt: Record<string, unknown>,
  profile: ReceiptCanonicalProfile,
  strict = false,
): string[] {
  const errors: string[] = [];
  const computed = computeContentHashes(receipt, profile);
  for (const field of ["context_hash", "output_hash"] as const) {
    const value = computed[field];
    const expected = String(receipt[field] ?? "");
    if (strict) {
      if (value === null) {
        const content = field === "context_hash" ? "inputs" : "outputs";
        errors.push(
          `${field} cannot be recomputed: receipt has no ${content} and declares ` +
            "no supported content omission",
        );
      } else if (receipt[field] !== value) {
        errors.push(`${field} mismatch: computed '${value}', expected '${expected}'`);
      }
      continue;
    }
    if (value !== null && expected && value !== expected) {
      errors.push(`${field} mismatch: computed '${value}', expected '${expected}'`);
    }
  }
  return errors;
}

// ── Receipt evidence under one canonical profile ─────────────────────

/**
 * Cryptographic evidence of one receipt, every part computed under the same
 * canonical profile: content hashes, short + full fingerprint, Ed25519
 * signature. Results from different profiles are never combined.
 */
export interface ReceiptEvidence {
  profile: ReceiptCanonicalProfile;
  fingerprintErrors: string[];
  contentHashErrors: string[];
  /** null when no key was supplied (signature not checked). */
  signatureErrors: string[] | null;
}

function evaluateEvidenceUnder(
  receipt: Record<string, unknown>,
  profile: ReceiptCanonicalProfile,
  publicKey: KeyObject | undefined,
  checkContent: boolean,
  strict: boolean,
): ReceiptEvidence {
  const signatureErrors = publicKey ? checkSignature(receipt, publicKey, profile) : null;
  let fingerprintErrors: string[];
  let contentHashErrors: string[];
  try {
    fingerprintErrors = checkFingerprint(receipt, profile, strict);
    contentHashErrors = checkContent ? checkContentHashes(receipt, profile, strict) : [];
  } catch (e) {
    // Ordinary receipts keep their existing behavior (the error propagates).
    // Only where the profiles can disagree (e.g. a property name that is not
    // valid Unicode, which §3.1 rejects) is the failure recorded so that the
    // other profile can still be evaluated on its own.
    if (profile === RECEIPT_CANONICAL_PROFILE && !receiptKeyOrderDiverges(receipt)) throw e;
    fingerprintErrors = [`Receipt canonicalization failed (${profile}): ${e}`];
    contentHashErrors = [];
  }
  return { profile, fingerprintErrors, contentHashErrors, signatureErrors };
}

function evidenceIntact(e: ReceiptEvidence, includeSignature: boolean): boolean {
  if (e.fingerprintErrors.length > 0 || e.contentHashErrors.length > 0) return false;
  return !includeSignature || e.signatureErrors === null || e.signatureErrors.length === 0;
}

/**
 * Evaluate receipt evidence, spec §3.1 profile first.
 *
 * The legacy UTF-16 profile (historical TypeScript receipts) is evaluated
 * only when the §3.1 evidence does not fully verify AND the receipt contains
 * property names the two profiles order differently -- otherwise both
 * profiles produce identical bytes and the result could not change.
 *
 * The returned evidence is always one profile's complete result:
 * 1. the first profile under which everything (incl. signature, when a key
 *    is given) verifies;
 * 2. else the first profile whose content hashes + fingerprints verify
 *    (its signature errors are reported);
 * 3. else the §3.1 result.
 * Issuer labels (tool_name, signed_by, ...) play no part in the choice.
 *
 * `strict` applies the strict fingerprint / content-hash comparisons (see
 * checkFingerprint, checkContentHashes) under every profile evaluated.
 */
export function evaluateReceiptEvidence(
  receipt: Record<string, unknown>,
  publicKey?: KeyObject,
  options: { checkContentHashes?: boolean; strict?: boolean } = {},
): ReceiptEvidence {
  const checkContent = options.checkContentHashes ?? true;
  const strict = options.strict === true;
  const current = evaluateEvidenceUnder(receipt, RECEIPT_CANONICAL_PROFILE, publicKey, checkContent, strict);
  if (evidenceIntact(current, true) || !receiptKeyOrderDiverges(receipt)) return current;

  const legacy = evaluateEvidenceUnder(
    receipt, LEGACY_RECEIPT_CANONICAL_PROFILE, publicKey, checkContent, strict,
  );
  if (evidenceIntact(legacy, true)) return legacy;
  if (evidenceIntact(current, false)) return current;
  if (evidenceIntact(legacy, false)) return legacy;
  return current;
}

/**
 * Gateway hashes_only call receipts (spec 2.14: "hash-only content
 * (inputs/outputs stripped, only content hashes retained)").
 *
 * Scope (deliberately narrow): content_mode='hashes_only' AND
 * enforcement_surface='gateway' AND not a manifest-family event
 * (session_manifest / *_invocation_anomaly keep their non-sensitive,
 * name-treated inputs and the normal rehash check). Other surfaces are not
 * evaluated here and keep their existing verdicts.
 *
 * Within scope:
 * - Genuine stripped shape: `inputs` and `outputs` are both empty objects and
 *   context_hash / output_hash are 64-hex. The emitter's digests of the
 *   original content cannot be recomputed from the receipt, so the content
 *   rehash is skipped and a HASHES_ONLY_CONTENT_OMITTED warning is surfaced.
 *   Fingerprint and signature checks are unaffected (both cover the digests).
 * - Malformed digest in the stripped shape: HASHES_ONLY_DIGEST_MALFORMED error.
 * - Any retained payload: HASHES_ONLY_CLAIM_WITH_CONTENT error; no exemption
 *   (the normal rehash check still runs).
 */
function classifyGatewayHashesOnly(receipt: Record<string, unknown>): {
  inScope: boolean;
  stripped: boolean;
  errors: string[];
  warnings: string[];
} {
  const out = { inScope: false, stripped: false, errors: [] as string[], warnings: [] as string[] };
  if (receipt.content_mode !== "hashes_only") return out;
  if (receipt.enforcement_surface !== "gateway") return out;
  const eventType = receipt.event_type;
  if (
    eventType === "session_manifest" ||
    (typeof eventType === "string" && VALID_ANOMALY_EVENT_TYPES.has(eventType))
  ) {
    return out;
  }
  out.inScope = true;

  const isEmptyContainer = (v: unknown): boolean =>
    typeof v === "object" && v !== null && !Array.isArray(v) && Object.keys(v).length === 0;

  if (!(isEmptyContainer(receipt.inputs) && isEmptyContainer(receipt.outputs))) {
    out.errors.push(
      "HASHES_ONLY_CLAIM_WITH_CONTENT: content_mode='hashes_only' is claimed on a " +
        "gateway call receipt but inputs/outputs retain content (expected empty " +
        "containers with only context_hash/output_hash retained)",
    );
    return out;
  }

  for (const field of ["context_hash", "output_hash"] as const) {
    const v = receipt[field];
    if (typeof v !== "string" || !HEX64_RE.test(v)) {
      out.errors.push(
        `HASHES_ONLY_DIGEST_MALFORMED: content_mode='hashes_only' stripped receipt ` +
          `has invalid ${field} (expected 64-char lowercase hex digest of the original content)`,
      );
    }
  }
  if (out.errors.length > 0) return out;

  out.stripped = true;
  out.warnings.push(
    "HASHES_ONLY_CONTENT_OMITTED: content_mode='hashes_only' -- inputs/outputs were " +
      "omitted at emission; context_hash and output_hash are the emitter's digests of " +
      "the original content and cannot be independently recomputed from this receipt. " +
      "Fingerprint and signature checks cover these digests.",
  );
  return out;
}

/**
 * Exact fingerprint-bound omission declaration the gateway records at
 * extensions["com.sanna.gateway"].content_omission for hashes_only call
 * receipts (extensions participate in the fingerprint). Mirrors Python
 * verify._HASHES_ONLY_CONTENT_OMISSION and gateway hashesOnlyContentOmission().
 */
function isExactContentOmission(value: unknown): boolean {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const v = value as Record<string, unknown>;
  const keys = Object.keys(v).sort();
  const expectedKeys = ["content_mode", "independently_rehashable", "omitted_paths", "retained_digests"];
  if (keys.length !== expectedKeys.length || keys.some((k, i) => k !== expectedKeys[i])) return false;
  const arrEq = (a: unknown, b: string[]) =>
    Array.isArray(a) && a.length === b.length && a.every((x, i) => x === b[i]);
  return (
    v.content_mode === "hashes_only" &&
    arrEq(v.omitted_paths, ["inputs", "outputs"]) &&
    arrEq(v.retained_digests, ["context_hash", "output_hash"]) &&
    v.independently_rehashable === false
  );
}

/** Ordinary call events per interceptor surface (hashes_only omission scope). */
const INTERCEPTOR_CALL_EVENTS = new Map<unknown, ReadonlySet<unknown>>([
  ["cli_interceptor", new Set(["cli_invocation_allowed", "cli_invocation_halted", "cli_invocation_escalated"])],
  ["http_interceptor", new Set(["api_invocation_allowed", "api_invocation_halted", "api_invocation_escalated"])],
]);

/**
 * hashes_only interceptor call receipts (spec 2.14), recognized only through
 * the exact declaration at extensions["com.sanna.interceptor"].content_omission
 * (fingerprint-bound). It applies to a content_mode='hashes_only' ordinary
 * call event of the matching cli_interceptor / http_interceptor surface with
 * empty inputs/outputs and 64-hex context_hash/output_hash; there the content
 * rehash is skipped (`declared`). A malformed or misplaced declaration is an
 * error; receipts without one keep the normal rehash.
 */
function checkInterceptorContentOmission(receipt: Record<string, unknown>): {
  declared: boolean;
  errors: string[];
} {
  const isObj = (v: unknown): v is Record<string, unknown> =>
    typeof v === "object" && v !== null && !Array.isArray(v);
  const extensions = receipt.extensions;
  const ns = isObj(extensions) ? extensions["com.sanna.interceptor"] : undefined;
  if (!isObj(ns) || !Object.prototype.hasOwnProperty.call(ns, "content_omission")) {
    return { declared: false, errors: [] };
  }
  if (!isExactContentOmission(ns.content_omission)) {
    return {
      declared: false,
      errors: [
        "HASHES_ONLY_OMISSION_DECLARATION_MALFORMED: " +
          "extensions['com.sanna.interceptor'].content_omission must be exactly " +
          "{content_mode: 'hashes_only', omitted_paths: ['inputs', 'outputs'], " +
          "retained_digests: ['context_hash', 'output_hash'], independently_rehashable: false}",
      ],
    };
  }
  const isEmpty = (v: unknown) => isObj(v) && Object.keys(v).length === 0;
  const isDigest = (v: unknown) => typeof v === "string" && HEX64_RE.test(v);
  const applicable =
    receipt.content_mode === "hashes_only" &&
    INTERCEPTOR_CALL_EVENTS.get(receipt.enforcement_surface)?.has(receipt.event_type) === true &&
    isEmpty(receipt.inputs) && isEmpty(receipt.outputs) &&
    isDigest(receipt.context_hash) && isDigest(receipt.output_hash);
  if (!applicable) {
    return {
      declared: false,
      errors: [
        "HASHES_ONLY_OMISSION_DECLARATION_MISMATCH: extensions['com.sanna.interceptor']." +
          "content_omission is declared but the receipt is not a content_mode='hashes_only' " +
          "cli_invocation_* / api_invocation_* call of the matching interceptor surface with " +
          "empty inputs/outputs and 64-hex context_hash/output_hash",
      ],
    };
  }
  return { declared: true, errors: [] };
}

/**
 * Attribute a hashes_only content omission to the emitter (spec 2.14).
 * Mirrors Python verify._check_hashes_only_attribution.
 *
 * content_mode is unfingerprinted metadata, so on its own it cannot attribute
 * the omission of inputs/outputs. A stripped gateway call receipt is
 * attributed when EITHER it carries the exact fingerprint-bound
 * content_omission declaration, OR (supported legacy receipts emitted before
 * the declaration existed) its Ed25519 signature was verified against the
 * caller-supplied trusted public key. Otherwise: HASHES_ONLY_OMISSION_UNATTESTED.
 * A malformed declaration, or one on a receipt that is not a stripped
 * hashes_only gateway call, is rejected regardless of signature.
 */
function checkHashesOnlyAttribution(
  receipt: Record<string, unknown>,
  stripped: boolean,
  signatureVerified: boolean,
): { errors: string[]; warnings: string[] } {
  const out = { errors: [] as string[], warnings: [] as string[] };
  const extensions = receipt.extensions;
  const gatewayExt =
    typeof extensions === "object" && extensions !== null && !Array.isArray(extensions)
      ? (extensions as Record<string, unknown>)["com.sanna.gateway"]
      : undefined;
  const present =
    typeof gatewayExt === "object" && gatewayExt !== null && !Array.isArray(gatewayExt) &&
    Object.prototype.hasOwnProperty.call(gatewayExt, "content_omission");

  if (present && !isExactContentOmission((gatewayExt as Record<string, unknown>).content_omission)) {
    out.errors.push(
      "HASHES_ONLY_OMISSION_DECLARATION_MALFORMED: " +
        "extensions['com.sanna.gateway'].content_omission must be exactly " +
        "{content_mode: 'hashes_only', omitted_paths: ['inputs', 'outputs'], " +
        "retained_digests: ['context_hash', 'output_hash'], " +
        "independently_rehashable: false}",
    );
    return out;
  }
  if (present && !stripped) {
    out.errors.push(
      "HASHES_ONLY_OMISSION_DECLARATION_MISMATCH: content_omission is " +
        "declared but the receipt is not a content_mode='hashes_only' gateway " +
        "call receipt with empty inputs/outputs (claim/state mismatch)",
    );
    return out;
  }
  if (!stripped) return out;

  if (present) {
    out.warnings.push(
      "HASHES_ONLY_OMISSION_DECLARED: content omission attributed by the " +
        "fingerprint-bound extensions['com.sanna.gateway'].content_omission " +
        "declaration; context_hash/output_hash were not independently recomputed",
    );
  } else if (signatureVerified) {
    out.warnings.push(
      "HASHES_ONLY_LEGACY_SIGNED: legacy hashes_only receipt without a " +
        "content_omission declaration; omission attributed via the verified " +
        "trusted receipt signature; context_hash/output_hash were not " +
        "independently recomputed",
    );
  } else {
    out.errors.push(
      "HASHES_ONLY_OMISSION_UNATTESTED: content_mode='hashes_only' gateway " +
        "call omits inputs/outputs without a fingerprint-bound " +
        "extensions['com.sanna.gateway'].content_omission declaration and no " +
        "trusted receipt signature was verified; the omission cannot be " +
        "attributed to the emitter",
    );
  }
  return out;
}

function checkStatusConsistency(receipt: Record<string, unknown>): string[] {
  const errors: string[] = [];
  const checks = (receipt.checks as Record<string, unknown>[]) ?? [];

  const standardChecks = checks.filter(
    (c) => !NON_EVALUATED.has(String(c.status ?? "")),
  );

  const FAIL_SEVERITIES = new Set(["critical", "high"]);
  const WARN_SEVERITIES = new Set(["warning", "medium", "low"]);

  const criticalFails = standardChecks.filter(
    (c) => !c.passed && FAIL_SEVERITIES.has(String(c.severity)),
  ).length;
  const warnFails = standardChecks.filter(
    (c) => !c.passed && WARN_SEVERITIES.has(String(c.severity)),
  ).length;
  const nonEvaluated = checks.filter(
    (c) => NON_EVALUATED.has(String(c.status ?? "")),
  );

  let computed: string;
  if (criticalFails > 0) computed = "FAIL";
  else if (warnFails > 0) computed = "WARN";
  else if (nonEvaluated.length > 0) computed = "PARTIAL";
  else computed = "PASS";

  // SAN-213 v1.3 enforcement override (parity with generateReceipt and
  // Python verify.py:479-491). Receipt status cannot contradict
  // enforcement.action: a receipt with action="halted" but
  // status="PASS" would misrepresent reality. Override only fires when
  // computed status is PASS — receipts whose checks already produced
  // WARN/FAIL/PARTIAL are left alone (matches Python's design choice;
  // the receipt is rejected by the status mismatch error if there's
  // an actual contradiction).
  const enforcement = receipt.enforcement as Record<string, unknown> | undefined;
  if (enforcement) {
    const enforcementAction = enforcement.action as string | undefined;
    if (computed === "PASS") {
      if (enforcementAction === "halted") {
        computed = "FAIL";
      } else if (enforcementAction === "warned") {
        computed = "WARN";
      } else if (enforcementAction === "escalated") {
        computed = "WARN";
      }
    }
  }

  const expected = String(receipt.status ?? "");
  if (computed !== expected) {
    const enforcementAction = enforcement?.action as string | undefined;
    let msg: string;
    if (enforcementAction) {
      msg = (
        `Status mismatch: receipt has enforcement.action='${enforcementAction}' ` +
        `with status='${expected}' but v1.3 spec §10 requires status='${computed}'. ` +
        `Receipt is cryptographically valid but semantically defective: ` +
        `the audit trail misrepresents what governance actually did.`
      );
    } else {
      msg = `Status mismatch: computed ${computed}, expected ${expected}`;
    }
    errors.push(msg);
  }

  // Check counts
  const actualPassed = standardChecks.filter((c) => c.passed).length;
  const actualFailed = standardChecks.length - actualPassed;

  if (receipt.checks_passed !== actualPassed) {
    errors.push(
      `checks_passed mismatch: got ${receipt.checks_passed}, expected ${actualPassed}`,
    );
  }
  if (receipt.checks_failed !== actualFailed) {
    errors.push(
      `checks_failed mismatch: got ${receipt.checks_failed}, expected ${actualFailed}`,
    );
  }

  return errors;
}

function checkTimestamp(receipt: Record<string, unknown>): string[] {
  const errors: string[] = [];
  const ts = receipt.timestamp as string | undefined;
  if (!ts) return errors;

  const parsed = new Date(ts);
  if (isNaN(parsed.getTime())) {
    errors.push(`Timestamp is not valid ISO 8601: '${ts}'`);
    return errors;
  }

  const now = Date.now();
  // Not in the future (with 5 minute tolerance for clock skew)
  if (parsed.getTime() > now + 5 * 60 * 1000) {
    errors.push(`Timestamp is in the future: '${ts}'`);
  }

  // Not impossibly old (before 2024-01-01)
  const minDate = new Date("2024-01-01T00:00:00Z");
  if (parsed.getTime() < minDate.getTime()) {
    errors.push(`Timestamp is impossibly old: '${ts}'`);
  }

  return errors;
}

/**
 * Verify a value is an exact spec section 2.11.1 redaction marker.
 *
 * A valid marker has exactly the shape
 * `{__redacted__: true, original_hash: "<64-hex>"}` -- extra keys or arrays
 * are malformed (schema RedactionMarker is additionalProperties:false).
 *
 * TS parallel of sanna-repo Python `_is_redaction_marker` in verify.py.
 * Internal helper for `checkGatewayRedactionMarkersCorrect`. NOT exported.
 *
 * Note: this helper validates the DICT marker shape for spec section 2.11.1
 * (gateway content redaction). It is DISTINCT from `isValidRedactionMarker`
 * in verifier-manifest.ts which validates the STRING marker shape for spec
 * section 2.14 / 2.22.5 (SAN-406 manifest content redaction). The two
 * helpers cover non-overlapping scopes.
 */
function isRedactionMarker(value: unknown): boolean {
  return isExactRedactionMarker(value);
}

const MARKER_MALFORMED_DETAIL =
  "malformed (expected exactly {__redacted__: true, original_hash: " +
  "<64-char lowercase hex>}; missing/invalid original_hash or extra keys)";

/**
 * Known redactable call slots that `redacted_fields` may declare: the
 * canonical library-mode fields, the gateway's actual call fields, and
 * inputs.query (schema-declared marker slot: inputs.query oneOf
 * RedactionMarker). Mirrors Python verify._GATEWAY_REDACTION_SLOTS.
 */
const REDACTABLE_CALL_SLOTS: ReadonlyMap<string, { container: "inputs" | "outputs"; key: string }> =
  new Map([
    ["inputs.context", { container: "inputs", key: "context" }],
    ["outputs.response", { container: "outputs", key: "response" }],
    ["inputs.args", { container: "inputs", key: "args" }],
    ["outputs.content", { container: "outputs", key: "content" }],
    ["inputs.query", { container: "inputs", key: "query" }],
  ]);

/**
 * Name-treated event (spec 2.14 / 2.22.5) that carries no call content.
 * Mirrors Python verify._is_protected_name_event_without_call_content.
 *
 * session_manifest / *_invocation_anomaly receipts protect names inside
 * extensions (validated by verifier-manifest.ts), not with 2.11.1 call
 * markers. Under content_mode='redacted' they need no call marker ONLY when
 * inputs/outputs carry nothing but the documented query (shared rule:
 * protectedEventRetainedPaths):
 * - session_manifest: query absent/empty, "session_manifest" or an exact marker;
 * - anomalies: query absent/empty, an exact marker, or the treated
 *   `<prefix><treated name>` form (anomalyQueryIsTreated);
 * - every other inputs/outputs value is null/undefined, "" or an exact
 *   2.11.1 marker.
 */
function isProtectedNameEventWithoutCallContent(receipt: Record<string, unknown>): boolean {
  const eventType = receipt.event_type;
  const isManifest = eventType === "session_manifest";
  const isAnomaly = typeof eventType === "string" && VALID_ANOMALY_EVENT_TYPES.has(eventType);
  if (!isManifest && !isAnomaly) return false;
  const isObj = (v: unknown): v is Record<string, unknown> =>
    typeof v === "object" && v !== null && !Array.isArray(v);
  if (!isObj(receipt.inputs) || !isObj(receipt.outputs)) return false;
  if (protectedEventRetainedPaths(receipt).length > 0) return false;
  return anomalyQueryIsTreated(receipt);
}

/**
 * Verify content_mode declaration matches actual spec section 2.11.1 marker state.
 *
 * Stable umbrella error code: `REDACTION_CLAIM_WITHOUT_MARKER` (cross-SDK aligned
 * with sanna-repo Python verifier at sanna/verify.py:_check_gateway_redaction_markers_correct).
 * Single umbrella covering three distinct rejection cases (the fixture and the
 * SDKs intentionally use one code for "redaction state mismatch" generally):
 *
 * 1. content_mode='redacted' is claimed but neither inputs.context nor
 *    outputs.response contains a valid spec section 2.11.1 marker.
 * 2. content_mode='redacted' and a field has __redacted__=true but the marker
 *    is malformed (missing or invalid original_hash). Attacker may have
 *    pre-populated a fake marker that bypassed FIX-12.
 * 3. content_mode='full' is claimed but a field IS a valid spec section 2.11.1
 *    marker. Claim/state mismatch the other direction.
 *
 * Scope note: inputs.context and outputs.response are always checked (the
 * emission-side scope of @sanna-ai/core's `applyRedactionMarkers`). In
 * addition, paths explicitly declared in `redacted_fields` (spec section
 * 2.11.2) are checked: the TypeScript gateway emits tool-call content at
 * inputs.args / outputs.content and declares those paths when it redacts
 * them. Declarations are restricted to the known slots in
 * REDACTABLE_CALL_SLOTS (the four above plus schema-declared inputs.query);
 * any other declared path is rejected under content_mode='redacted'. Every
 * declared path must hold an exact two-field marker under
 * content_mode='redacted', and must NOT hold one under content_mode='full'.
 * Undeclared values at other paths are never reinterpreted as a redaction
 * claim (raw tool arguments may legitimately be marker-shaped).
 *
 * Manifest-family receipts (event_type session_manifest / *_invocation_anomaly)
 * use content_mode for spec section 2.14 / 2.22.5 NAME treatment, validated by
 * verifier-manifest.ts, not for 2.11.1 call-content markers. They are exempt
 * from rule 1 only when they carry no call content beyond the documented
 * (treated) query -- see isProtectedNameEventWithoutCallContent.
 *
 * If future spec changes extend the redactable-field set, this function must
 * be updated in lockstep with the Python counterpart at sanna-repo's
 * sanna/verify.py.
 *
 * @param receipt The receipt object to verify.
 * @returns An array of error strings, each prefixed with REDACTION_CLAIM_WITHOUT_MARKER:.
 *          Empty array if all states are consistent.
 */
export function checkGatewayRedactionMarkersCorrect(receipt: Record<string, unknown>): string[] {
  const errors: string[] = [];
  const contentMode = receipt.content_mode as string | null | undefined;
  const inputs = (receipt.inputs as Record<string, unknown>) ?? {};
  const outputs = (receipt.outputs as Record<string, unknown>) ?? {};
  const ctx = inputs.context;
  const resp = outputs.response;

  const isMarkerAttempt = (v: unknown): boolean =>
    typeof v === "object" && v !== null && (v as Record<string, unknown>).__redacted__ === true;

  const ctxIsMarkerAttempt = isMarkerAttempt(ctx);
  const respIsMarkerAttempt = isMarkerAttempt(resp);
  const ctxIsValidMarker = ctxIsMarkerAttempt && isRedactionMarker(ctx);
  const respIsValidMarker = respIsMarkerAttempt && isRedactionMarker(resp);

  // Declared redacted_fields (spec 2.11.2). Only the known redactable call
  // slots may be declared (cross-SDK aligned with the Python verifier): the
  // canonical inputs.context / outputs.response and the gateway's actual call
  // fields inputs.args / outputs.content. Any other declared path is rejected
  // under content_mode='redacted' and can never establish a redaction claim.
  const declaredRaw = receipt.redacted_fields;
  const declared: Array<{ path: string; supported: boolean; validMarker: boolean }> = [];
  if (Array.isArray(declaredRaw)) {
    for (const entry of declaredRaw) {
      const path = typeof entry === "string" ? entry : JSON.stringify(entry);
      const slot = typeof entry === "string" ? REDACTABLE_CALL_SLOTS.get(entry) : undefined;
      if (!slot) {
        declared.push({ path, supported: false, validMarker: false });
        continue;
      }
      const container = slot.container === "inputs" ? inputs : outputs;
      const value = Object.prototype.hasOwnProperty.call(container, slot.key)
        ? container[slot.key]
        : undefined;
      declared.push({ path, supported: true, validMarker: isRedactionMarker(value) });
    }
  }
  const anyDeclaredValid = declared.some((d) => d.validMarker);

  if (contentMode === "redacted") {
    // Name-treated events with no call content protect names in extensions
    // (validated by verifier-manifest.ts), so they need no call marker.
    if (
      !(ctxIsValidMarker || respIsValidMarker || anyDeclaredValid) &&
      !isProtectedNameEventWithoutCallContent(receipt)
    ) {
      errors.push(
        "REDACTION_CLAIM_WITHOUT_MARKER: content_mode='redacted' is claimed " +
          "but neither inputs.context nor outputs.response contains a valid " +
          "spec section 2.11.1 marker",
      );
    }
    for (const d of declared) {
      if (!d.supported) {
        errors.push(
          `REDACTION_CLAIM_WITHOUT_MARKER: redacted_fields entry '${d.path}' ` +
            "is not a known redactable slot (inputs.context, outputs.response, " +
            "inputs.args, outputs.content, inputs.query)",
        );
      } else if (!d.validMarker) {
        errors.push(
          `REDACTION_CLAIM_WITHOUT_MARKER: redacted_fields declares '${d.path}' ` +
            "but it does not hold a valid (exact two-field) spec section 2.11.1 marker",
        );
      }
    }
    if (ctxIsMarkerAttempt && !ctxIsValidMarker) {
      errors.push(
        `REDACTION_CLAIM_WITHOUT_MARKER: inputs.context marker is ${MARKER_MALFORMED_DETAIL}`,
      );
    }
    if (respIsMarkerAttempt && !respIsValidMarker) {
      errors.push(
        `REDACTION_CLAIM_WITHOUT_MARKER: outputs.response marker is ${MARKER_MALFORMED_DETAIL}`,
      );
    }
  } else if (contentMode === "full") {
    if (ctxIsValidMarker || respIsValidMarker) {
      errors.push(
        "REDACTION_CLAIM_WITHOUT_MARKER: content_mode='full' is claimed but " +
          "inputs/outputs contain spec section 2.11.1 markers (claim/state mismatch)",
      );
    }
    for (const d of declared) {
      if (d.validMarker) {
        errors.push(
          "REDACTION_CLAIM_WITHOUT_MARKER: content_mode='full' is claimed but " +
            `redacted_fields path '${d.path}' holds a spec section 2.11.1 marker ` +
            "(claim/state mismatch)",
        );
      }
    }
  }

  return errors;
}

// ── Gateway Receipt Triad (spec §7.2) ────────────────────────────────

type TriadToolCall =
  | { tool: string; args: Record<string, unknown>; tsInputs: boolean }
  | { skip: string };

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/** True when `v` holds a number Python's gateway hashes differently (float / beyond 2^53). */
function hasNonSafeIntegerNumber(v: unknown): boolean {
  if (typeof v === "number") return !Number.isSafeInteger(v);
  if (Array.isArray(v)) return v.some(hasNonSafeIntegerNumber);
  if (isPlainObject(v)) return Object.values(v).some(hasNonSafeIntegerNumber);
  return false;
}

/**
 * Tool name and arguments recorded in a gateway receipt. TypeScript layout:
 * `inputs.tool` / `inputs.args`. Python layout: `action.tool` in the gateway
 * extension plus JSON arguments in `inputs.context`. `skip` is a fixed
 * description (never receipt content). Mirrors Python verify._gateway_tool_call.
 */
function gatewayToolCall(
  receipt: Record<string, unknown>,
  gw: Record<string, unknown>,
): TriadToolCall {
  const inputs: Record<string, unknown> = isPlainObject(receipt.inputs) ? receipt.inputs : {};
  const has =(k: string) => Object.prototype.hasOwnProperty.call(inputs, k);

  if (has("tool") || has("args")) {
    const { tool, args } = inputs;
    if (isPlainObject(args) && args.__redacted__ === true) return { skip: "inputs.args is redacted" };
    if (typeof tool !== "string" || !isPlainObject(args)) {
      return { skip: "inputs.tool / inputs.args are not a tool name and argument object" };
    }
    return { tool, args, tsInputs: true };
  }

  const tool = isPlainObject(gw.action) ? gw.action.tool : undefined;
  if (typeof tool !== "string" || !tool || !has("context")) {
    return { skip: "the tool call is not recorded in the receipt (e.g. hashes_only)" };
  }
  const context = inputs.context;
  if (typeof context !== "string") return { skip: "inputs.context is redacted" };
  if (context.includes("[TRUNCATED") || context.includes("[REDACTED")) {
    return { skip: "stored arguments are truncated or redacted" };
  }
  if (context === "") return { tool, args: {}, tsInputs: false }; // Python stores "" for no arguments
  let args: unknown;
  try {
    args = JSON.parse(context);
  } catch {
    return { skip: "inputs.context is not valid JSON" };
  }
  if (!isPlainObject(args)) return { skip: "inputs.context is not a JSON object" };
  if (hasNonSafeIntegerNumber(args)) return { skip: "arguments cannot be canonicalized" };
  return { tool, args, tsInputs: false };
}

/**
 * Verify extensions["com.sanna.gateway"].receipt_triad input_hash /
 * action_hash. Mirrors Python verify.verify_receipt_triad (same messages).
 *
 * - action_hash must equal input_hash at the gateway boundary (spec §7.5).
 * - When the tool call is in the receipt, input_hash must equal SHA-256 of
 *   canonical `{"tool", "args"}` (`_justification` removed). For the
 *   TypeScript `inputs.tool` / `inputs.args` layout only, the historical
 *   TypeScript commitment over `{"tool_name", "arguments"}` is also accepted
 *   and reported with GATEWAY_TRIAD_HISTORICAL_TS_SHAPE. Both use `profile`,
 *   the one profile governing the receipt's other evidence.
 * - Without that material (hashes_only, redacted, truncated) nothing is
 *   recomputed: GATEWAY_TRIAD_NOT_RECOMPUTED warning, never a match.
 * reasoning_hash cannot be recomputed (the justification is not stored). With
 * `strict` its format (bare 64 lowercase hex) is validated too, so all three
 * nested digests are shape-checked, as in Python verify_receipt_triad.
 */
export function checkGatewayTriad(
  receipt: Record<string, unknown>,
  profile: ReceiptCanonicalProfile,
  options: { strict?: boolean } = {},
): { present: boolean; recomputed: boolean; errors: string[]; warnings: string[] } {
  const out = { present: false, recomputed: false, errors: [] as string[], warnings: [] as string[] };
  const gw = isPlainObject(receipt.extensions) ? receipt.extensions["com.sanna.gateway"] : undefined;
  const triad = isPlainObject(gw) ? gw.receipt_triad : undefined;
  if (!isPlainObject(gw) || !isPlainObject(triad)) return out;
  out.present = true;

  const inputHash = triad.input_hash;
  const reasoningHash = triad.reasoning_hash;
  const actionHash = triad.action_hash;
  if (typeof inputHash !== "string" || !HEX64_RE.test(inputHash)) {
    out.errors.push(`input_hash has invalid format: '${String(inputHash ?? "")}'`);
  }
  if (options.strict === true && (typeof reasoningHash !== "string" || !HEX64_RE.test(reasoningHash))) {
    out.errors.push(`reasoning_hash has invalid format: '${String(reasoningHash ?? "")}'`);
  }
  if (typeof actionHash !== "string" || !HEX64_RE.test(actionHash)) {
    out.errors.push(`action_hash has invalid format: '${String(actionHash ?? "")}'`);
  }
  if (triad.context_limitation === "gateway_boundary" && inputHash !== actionHash) {
    out.errors.push(
      "Gateway boundary violation: input_hash != action_hash " +
        "(at gateway boundary these must be equal)",
    );
  }

  const notRecomputed = (reason: string) =>
    out.warnings.push(
      `GATEWAY_TRIAD_NOT_RECOMPUTED: input_hash/action_hash were not ` +
        `independently recomputed: ${reason}`,
    );
  const call = gatewayToolCall(receipt, gw);
  if ("skip" in call) {
    notRecomputed(call.skip);
    return out;
  }

  const argsClean = Object.fromEntries(
    Object.entries(call.args).filter(([k]) => k !== "_justification"),
  );
  let protocol = "";
  let historical: string | null = null;
  try {
    protocol = hashReceiptObj({ tool: call.tool, args: argsClean }, profile);
    historical = call.tsInputs
      ? hashReceiptObj({ tool_name: call.tool, arguments: call.args }, profile)
      : null;
  } catch {
    notRecomputed("arguments cannot be canonicalized");
    return out;
  }

  out.recomputed = true;
  if (inputHash === protocol) return out;
  if (historical !== null && inputHash === historical) {
    out.warnings.push(
      "GATEWAY_TRIAD_HISTORICAL_TS_SHAPE: input_hash/action_hash match the " +
        "historical TypeScript gateway commitment over {tool_name, arguments}, " +
        "recomputed from inputs.tool/inputs.args; spec Section 7.2 receipts " +
        "commit to {tool, args}",
    );
    return out;
  }
  out.errors.push(`input_hash mismatch: stored ${String(inputHash ?? "")}, recomputed ${protocol}`);
  return out;
}

/**
 * CFC-C (spec §2.23.4, §4.6): halt evidence must name the policy the receipt
 * cites. When `enforcement.constitution_status_evidence` is present (a
 * non-null value), its `constitution_policy_hash` must be a 64-char lowercase
 * SHA-256 hex string exactly equal to `constitution_ref.policy_hash`. A
 * malformed evidence object or a missing, malformed or different reference is
 * an error. Absent or null evidence is out of scope (present=false), matching
 * the schema's CFC-B/CFC-D treatment of null evidence. Purely local: no policy
 * or network lookup.
 */
export function checkConstitutionStatusBinding(
  receipt: Record<string, unknown>,
): { present: boolean; errors: string[] } {
  const enforcement = receipt.enforcement;
  if (!isPlainObject(enforcement)) return { present: false, errors: [] };
  if (!Object.prototype.hasOwnProperty.call(enforcement, "constitution_status_evidence")) {
    return { present: false, errors: [] };
  }
  const evidence = enforcement.constitution_status_evidence;
  if (evidence === null || evidence === undefined) return { present: false, errors: [] };

  const prefix = "CFC-C (spec Section 2.23.4): ";
  if (!isPlainObject(evidence)) {
    return { present: true, errors: [`${prefix}enforcement.constitution_status_evidence must be an object`] };
  }
  const evidenceHash = Object.prototype.hasOwnProperty.call(evidence, "constitution_policy_hash")
    ? evidence.constitution_policy_hash
    : undefined;
  if (typeof evidenceHash !== "string" || !HEX64_RE.test(evidenceHash)) {
    return {
      present: true,
      errors: [
        `${prefix}enforcement.constitution_status_evidence.constitution_policy_hash is ` +
          `missing or malformed (expected 64 lowercase hex chars)`,
      ],
    };
  }
  const ref = receipt.constitution_ref;
  const refHash =
    isPlainObject(ref) && Object.prototype.hasOwnProperty.call(ref, "policy_hash")
      ? ref.policy_hash
      : undefined;
  if (typeof refHash !== "string" || refHash.length === 0) {
    return {
      present: true,
      errors: [
        `${prefix}constitution status evidence is present but the receipt has no ` +
          `constitution_ref.policy_hash to bind it to`,
      ],
    };
  }
  if (refHash !== evidenceHash) {
    return {
      present: true,
      errors: [
        `${prefix}enforcement.constitution_status_evidence.constitution_policy_hash ` +
          `'${evidenceHash}' does not equal constitution_ref.policy_hash '${refHash}'`,
      ],
    };
  }
  return { present: true, errors: [] };
}

// ── Public API ───────────────────────────────────────────────────────

/**
 * Verify a receipt's integrity.
 *
 * Runs all checks independently and reports all failures:
 * 1. Schema validation (required fields, format)
 * 2. Signature verification (Ed25519)
 * 3. Fingerprint recalculation
 * 4. Content hash verification
 * 5. Status/count consistency, plus CFC-C halt-evidence binding when
 *    constitution status evidence is present (checkConstitutionStatusBinding)
 * 6. Timestamp sanity
 * 7. Gateway Receipt Triad input/action commitment (checkGatewayTriad)
 *
 * `options.strict` (used by `sanna verify --strict` / `sanna-verify --strict`)
 * additionally requires, for a successful verdict:
 * - the complete pinned receipt schema (not only its conditional rules),
 *   including the registered tool_name values and every digest pattern;
 * - exact short AND full fingerprint comparison (no skip when absent/empty);
 * - exact context_hash / output_hash comparison unless the content omission
 *   is a supported, attributed one (gateway hashes_only stripped call, or the
 *   exact interceptor content_omission declaration);
 * - bare 64-hex input_hash, reasoning_hash and action_hash when the nested
 *   extensions["com.sanna.gateway"].receipt_triad is present.
 * Without it the behavior is unchanged.
 */
export function verifyReceipt(
  receipt: Record<string, unknown>,
  publicKey?: KeyObject,
  options: VerifyReceiptOptions = {},
): VerificationResult {
  const strict = options.strict === true;
  const allErrors: string[] = [];
  const warnings: string[] = [];
  const checksPerformed: string[] = [];
  const errorsByCheck: Record<string, string[]> = {};
  const record = (check: string, errs: readonly string[]) => {
    (errorsByCheck[check] ??= []).push(...errs);
    allErrors.push(...errs);
  };

  // 1. Schema validation
  checksPerformed.push("schema");
  const schemaErrors = checkSchema(receipt, strict);
  record("schema", schemaErrors);

  // Legacy warning for pre-v1.3 receipts missing new fields. Mirrors Python verify.py:927-940.
  const cvStr = String(receipt.checks_version ?? "");
  const cvLegacy = parseInt(cvStr, 10);
  if (!isNaN(cvLegacy) && (cvLegacy === 6 || cvLegacy === 7)) {
    if (!receipt.enforcement_surface) {
      warnings.push(
        `Pre-v1.3 receipt (checks_version=${cvLegacy}): ` +
        `'enforcement_surface' field not present. This field was added in ` +
        `v1.3 (checks_version 8) and is not required at this protocol version. ` +
        `Re-generate with SDK >=1.3 for v1.3 integrity claims.`
      );
    }
    if (!receipt.invariants_scope) {
      warnings.push(
        `Pre-v1.3 receipt (checks_version=${cvLegacy}): ` +
        `'invariants_scope' field not present. This field was added in ` +
        `v1.3 (checks_version 8) and is not required at this protocol version.`
      );
    }
  }

  // SAN-371: cv=9 receipts pass with informational warning indicating
  // partial R6 conformance only (agent_identity absent at cv<10 per spec
  // Section 2.19 line 780). cv=10 binds agent_identity for full R6.
  if (!isNaN(cvLegacy) && cvLegacy === 9) {
    warnings.push(
      "CV9_LEGACY: Receipt at checks_version=9 (v1.4) verified successfully " +
      "with the 20-field fingerprint formula. cv=9 receipts indicate partial " +
      "R6 conformance only; agent_identity is absent. Receipts emitted at " +
      "cv=10 (v1.5) bind agent_identity for full R6 conformance per spec " +
      "Section 2.19. No re-emission required: existing signed cv=9 receipts " +
      "remain cryptographically valid indefinitely."
    );
  }

  // Signature, fingerprints and content hashes are evaluated together under
  // one canonical profile (spec §3.1 first; legacy TS order only when
  // relevant). A stripped hashes_only receipt has no content to rehash.
  const hashesOnly = classifyGatewayHashesOnly(receipt);
  const interceptorOmission = checkInterceptorContentOmission(receipt);
  const skipRehash = hashesOnly.stripped || interceptorOmission.declared;
  const evidence = evaluateReceiptEvidence(receipt, publicKey, {
    checkContentHashes: !skipRehash,
    strict,
  });

  // 2. Signature verification
  let signatureVerified = false;
  if (publicKey) {
    checksPerformed.push("signature");
    const sigErrors = evidence.signatureErrors ?? [];
    record("signature", sigErrors);
    signatureVerified = sigErrors.length === 0;
  } else if (receipt.receipt_signature) {
    warnings.push("Signature present but no public key provided for verification");
  }

  // 3. Fingerprint recalculation
  checksPerformed.push("fingerprint");
  record("fingerprint", evidence.fingerprintErrors);

  // 4. Content hash verification
  checksPerformed.push("content_hashes");
  record("content_hashes", hashesOnly.errors);
  warnings.push(...hashesOnly.warnings);
  record("content_hashes", interceptorOmission.errors);
  if (interceptorOmission.declared) {
    warnings.push(
      "HASHES_ONLY_OMISSION_DECLARED: content omission declared by the fingerprint-bound " +
        "extensions['com.sanna.interceptor'].content_omission; content rehash skipped -- " +
        "context_hash/output_hash are covered by the fingerprint" +
        (signatureVerified ? " and the verified receipt signature" : " only (no receipt signature verified)"),
    );
  }
  if (!skipRehash) {
    record("content_hashes", evidence.contentHashErrors);
  }
  if (evidence.profile === LEGACY_RECEIPT_CANONICAL_PROFILE) {
    warnings.push(
      "LEGACY_UTF16_KEY_ORDER: content hashes, fingerprints" +
        (publicKey ? " and signature" : "") +
        " were evaluated under the historical TypeScript canonicalization " +
        "(property names in UTF-16 code-unit order). New receipts use spec " +
        "Section 3.1 UTF-8 byte order.",
    );
  }
  // hashes_only omission attribution: fingerprint-bound declaration, or a
  // verified trusted signature for legacy receipts. Skipped when the
  // hashes_only shape check already failed (Python returns early there).
  if (hashesOnly.errors.length === 0) {
    const attribution = checkHashesOnlyAttribution(receipt, hashesOnly.stripped, signatureVerified);
    record("content_hashes", attribution.errors);
    warnings.push(...attribution.warnings);
  }
  record("content_hashes", checkGatewayRedactionMarkersCorrect(receipt)); // SAN-516 PR 3 of 3

  // Gateway Receipt Triad input/action commitment (spec §7.2), under the
  // same profile as the rest of the evidence.
  const triad = checkGatewayTriad(receipt, evidence.profile, { strict });
  if (triad.recomputed) checksPerformed.push("gateway_triad");
  allErrors.push(...triad.errors);
  warnings.push(...triad.warnings);

  // 5. Status/count consistency
  checksPerformed.push("status_consistency");
  const statusErrors = checkStatusConsistency(receipt);
  record("status_consistency", statusErrors);

  // 5b. CFC-C halt-evidence binding (spec §2.23.4, §4.6). Runs only when
  // status evidence is present, so other receipts' results are unchanged.
  const statusBinding = checkConstitutionStatusBinding(receipt);
  if (statusBinding.present) {
    checksPerformed.push("constitution_status_binding");
    record("constitution_status_binding", statusBinding.errors);
  }

  // 6. Timestamp sanity
  checksPerformed.push("timestamp");
  const tsErrors = checkTimestamp(receipt);
  record("timestamp", tsErrors);

  // SAN-358: manifest/anomaly semantic checks
  const eventType = receipt.event_type as string | undefined;
  let manifestChecks: Check[] = [];
  if (eventType === "session_manifest") {
    checksPerformed.push("manifest_checks");
    manifestChecks = verifySessionManifestReceipt(receipt);
    record("manifest_checks", []);
    for (const chk of manifestChecks) {
      if (chk.status === "FAIL") record("manifest_checks", [chk.message]);
      else if (chk.status === "WARN") warnings.push(chk.message);
    }
  } else if (eventType && VALID_ANOMALY_EVENT_TYPES.has(eventType)) {
    checksPerformed.push("manifest_checks");
    manifestChecks = verifyInvocationAnomalyReceipt(receipt, null);
    record("manifest_checks", []);
    for (const chk of manifestChecks) {
      if (chk.status === "FAIL") record("manifest_checks", [chk.message]);
      else if (chk.status === "WARN") warnings.push(chk.message);
    }
  }

  return {
    valid: allErrors.length === 0,
    errors: allErrors,
    warnings,
    checks_performed: checksPerformed,
    checks: manifestChecks,
    canonical_profile: evidence.profile,
    errors_by_check: errorsByCheck,
  };
}

export function verifyReceiptSet(
  receipts: Record<string, unknown>[],
  publicKey?: KeyObject,
): Record<string, VerificationResult> {
  const results: Record<string, VerificationResult> = {};
  for (const receipt of receipts) {
    const rid = String(receipt.receipt_id ?? "unknown");
    results[rid] = verifyReceipt(receipt, publicKey);
  }
  // Cross-receipt anomaly pass
  for (const receipt of receipts) {
    const rid = String(receipt.receipt_id ?? "unknown");
    const et = receipt.event_type as string | undefined;
    if (et && VALID_ANOMALY_EVENT_TYPES.has(et)) {
      // Only checks 11/12 depend on the set; the per-receipt checks (event
      // type, redaction_markers_correct) were already counted by verifyReceipt
      // and must not be counted twice. Mirrors Python verify_receipt_set.
      const crossChecks = verifyInvocationAnomalyReceipt(receipt, receipts).filter((c) =>
        CROSS_RECEIPT_CHECK_NAMES.has(c.name),
      );
      const result = results[rid];
      result.checks = [
        ...(result.checks ?? []).filter((c) => !CROSS_RECEIPT_CHECK_NAMES.has(c.name)),
        ...crossChecks,
      ];
      // Re-derive errors/warnings from cross-receipt checks (replaces single-receipt WARNs)
      // Remove single-receipt WARN messages for the two cross-receipt checks
      result.warnings = result.warnings.filter(
        (w) => w !== "Cross-receipt parent resolution requires receipt set; use verify_receipt_set"
      );
      for (const chk of crossChecks) {
        if (chk.status === "FAIL") result.errors.push(chk.message);
        else if (chk.status === "WARN") result.warnings.push(chk.message);
      }
      result.valid = result.errors.length === 0;
    }
  }
  return results;
}
