/**
 * Sanna evidence bundle — self-contained verification archives.
 *
 * A bundle is a zip archive containing a receipt, the constitution that
 * drove its evaluation, and the public key(s) needed for offline Ed25519
 * signature verification.
 *
 * Bundle structure:
 *   receipt.json
 *   constitution.yaml
 *   public_keys/{key_id}.pub
 *   metadata.json
 */

import AdmZip from "adm-zip";
import { readFileSync, existsSync, mkdirSync } from "node:fs";
import { resolve, dirname, posix } from "node:path";
import { createPublicKey } from "node:crypto";
import type { KeyObject } from "node:crypto";
import yaml from "js-yaml";

import {
  verifyConstitutionSignature,
  parseConstitution,
  constitutionToSignableDict,
  computeConstitutionHash,
} from "./constitution.js";
import { loadPublicKey, getKeyId, isEd25519Key, verify as verifyEd25519 } from "./crypto.js";
import { canonicalizeReceipt, hashReceiptObj, RECEIPT_CANONICAL_PROFILE } from "./hashing.js";
import { verifyReceipt } from "./verifier.js";
import { computeFingerprints, TOOL_VERSION } from "./receipt.js";
import type {
  BundleApprovalEvidence,
  BundleApprovalScope,
  BundleApproverAuthentication,
  BundleCheck,
  BundleProvenanceLinkage,
  BundleRevisionLinkage,
  BundleSharedKeyRole,
  BundleVerificationResult,
  Constitution,
  CreateBundleOptions,
} from "./types.js";

const BUNDLE_FORMAT_VERSION = "1.0.0";
const MAX_BUNDLE_MEMBERS = 10;
const MAX_BUNDLE_FILE_SIZE = 10 * 1024 * 1024; // 10 MB
const EXPECTED_MEMBERS = new Set(["receipt.json", "constitution.yaml", "metadata.json"]);
const EXPECTED_PREFIX = "public_keys/";

// ── Bundle creation ──────────────────────────────────────────────────

export function createBundle(opts: CreateBundleOptions): string {
  const { receiptPath, constitutionPath, publicKeyPath, outputPath, description } = opts;

  // Validate inputs
  for (const [p, label] of [
    [receiptPath, "Receipt"],
    [constitutionPath, "Constitution"],
    [publicKeyPath, "Public key"],
  ] as const) {
    if (!existsSync(p)) {
      throw new Error(`${label} not found: ${p}`);
    }
  }

  // Validate receipt
  const receiptText = readFileSync(receiptPath, "utf-8");
  let receipt: Record<string, unknown>;
  try {
    receipt = JSON.parse(receiptText) as Record<string, unknown>;
  } catch (e) {
    throw new Error(`Receipt is not valid JSON: ${e}`);
  }
  if (!receipt.receipt_signature) {
    throw new Error("Receipt is not signed (no receipt_signature).");
  }

  // Validate constitution
  const constitutionText = readFileSync(constitutionPath, "utf-8");
  let constData: Record<string, unknown>;
  if (constitutionPath.endsWith(".yaml") || constitutionPath.endsWith(".yml")) {
    constData = yaml.load(constitutionText) as Record<string, unknown>;
  } else {
    constData = JSON.parse(constitutionText) as Record<string, unknown>;
  }
  if (!constData.policy_hash) {
    throw new Error(`Constitution is not signed (no policy_hash): ${constitutionPath}`);
  }
  const prov = (constData.provenance ?? {}) as Record<string, unknown>;
  const sig = (prov.signature ?? {}) as Record<string, unknown>;
  if (!sig.value || !sig.key_id) {
    throw new Error(
      `Constitution is not Ed25519-signed (missing signature.value or key_id): ${constitutionPath}`,
    );
  }

  // Load public key
  const publicKey = loadPublicKey(publicKeyPath);
  const keyId = getKeyId(publicKey);

  // Build metadata
  const metadata: Record<string, unknown> = {
    bundle_format_version: BUNDLE_FORMAT_VERSION,
    created_at: new Date().toISOString(),
    tool_version: TOOL_VERSION,
    description: description ?? "",
  };

  // Create zip
  const zip = new AdmZip();
  zip.addFile("receipt.json", Buffer.from(receiptText, "utf-8"));
  zip.addFile("constitution.yaml", Buffer.from(constitutionText, "utf-8"));
  zip.addFile(
    `public_keys/${keyId}.pub`,
    Buffer.from(readFileSync(publicKeyPath, "utf-8"), "utf-8"),
  );
  zip.addFile("metadata.json", Buffer.from(JSON.stringify(metadata, null, 2), "utf-8"));

  // Ensure output directory exists
  const outDir = dirname(resolve(outputPath));
  if (outDir) mkdirSync(outDir, { recursive: true });

  zip.writeZip(resolve(outputPath));
  return resolve(outputPath);
}

// ── Bundle verification ──────────────────────────────────────────────

export function verifyBundle(
  bundlePath: string,
  strict: boolean = true,
  trustedKeyIds: Set<string> | null = null,
): BundleVerificationResult {
  if (!existsSync(bundlePath)) {
    throw new Error(`Bundle not found: ${bundlePath}`);
  }

  const checks: BundleCheck[] = [];
  const errors: string[] = [];
  let receiptSummary: Record<string, unknown> | null = null;
  let trustAnchored = false;

  // Open zip
  let zip: AdmZip;
  try {
    zip = new AdmZip(bundlePath);
  } catch {
    return {
      valid: false,
      checks: [{ name: "Bundle structure", passed: false, detail: "Not a valid zip file" }],
      receipt_summary: null,
      errors: ["Not a valid zip file"],
      trust_anchored: false,
    };
  }

  const entries = zip.getEntries();
  const memberNames = entries.map((e) => e.entryName);

  // Guard: max members
  if (memberNames.length > MAX_BUNDLE_MEMBERS) {
    const detail = `Too many members: ${memberNames.length} (max ${MAX_BUNDLE_MEMBERS})`;
    checks.push({ name: "Bundle structure", passed: false, detail });
    return { valid: false, checks, receipt_summary: null, errors: [detail], trust_anchored: false };
  }

  // Guard: path safety
  for (const name of memberNames) {
    if (name.startsWith("/") || posix.isAbsolute(name)) {
      const detail = `Zip member has absolute path: '${name}'`;
      checks.push({ name: "Bundle structure", passed: false, detail });
      return { valid: false, checks, receipt_summary: null, errors: [detail], trust_anchored: false };
    }
    if (name.includes("\\")) {
      const detail = `Zip member contains backslash: '${name}'`;
      checks.push({ name: "Bundle structure", passed: false, detail });
      return { valid: false, checks, receipt_summary: null, errors: [detail], trust_anchored: false };
    }
    if (name.includes("..")) {
      const detail = `Unsafe path in bundle: '${name}'`;
      checks.push({ name: "Bundle structure", passed: false, detail });
      return { valid: false, checks, receipt_summary: null, errors: [detail], trust_anchored: false };
    }
    // Check expected members
    if (!EXPECTED_MEMBERS.has(name) && !(name.startsWith(EXPECTED_PREFIX) && name.endsWith(".pub"))) {
      const detail = `Unexpected member in bundle: '${name}'`;
      checks.push({ name: "Bundle structure", passed: false, detail });
      return { valid: false, checks, receipt_summary: null, errors: [detail], trust_anchored: false };
    }
  }

  // Guard: file sizes
  for (const entry of entries) {
    if (entry.header.size > MAX_BUNDLE_FILE_SIZE) {
      const detail = `Member '${entry.entryName}' too large: ${entry.header.size} bytes (max ${MAX_BUNDLE_FILE_SIZE})`;
      checks.push({ name: "Bundle structure", passed: false, detail });
      return { valid: false, checks, receipt_summary: null, errors: [detail], trust_anchored: false };
    }
  }

  // Step 1: Bundle structure
  const missing: string[] = [];
  if (!memberNames.includes("receipt.json")) missing.push("receipt.json");
  if (!memberNames.includes("constitution.yaml")) missing.push("constitution.yaml");
  const hasPubKeys = memberNames.some((n) => n.startsWith(EXPECTED_PREFIX) && n.endsWith(".pub"));
  if (!hasPubKeys) missing.push("public_keys/*.pub");

  if (missing.length > 0) {
    const detail = `Missing: ${missing.join(", ")}`;
    checks.push({ name: "Bundle structure", passed: false, detail });
    return { valid: false, checks, receipt_summary: null, errors: [detail], trust_anchored: false };
  }
  checks.push({ name: "Bundle structure", passed: true, detail: "All required files present" });

  // Load receipt
  let receipt: Record<string, unknown>;
  const receiptEntry = zip.getEntry("receipt.json")!;
  try {
    receipt = JSON.parse(receiptEntry.getData().toString("utf-8")) as Record<string, unknown>;
  } catch (e) {
    checks.push({ name: "Receipt schema", passed: false, detail: `Invalid JSON: ${e}` });
    return { valid: false, checks, receipt_summary: null, errors: [`Invalid JSON: ${e}`], trust_anchored: false };
  }

  // Build receipt summary
  const constRef = (receipt.constitution_ref ?? {}) as Record<string, unknown>;
  const docId = constRef.document_id as string | undefined;
  receiptSummary = {
    correlation_id: receipt.correlation_id,
    status: receipt.status,
    agent_name: docId ? docId.split("/")[0] : null,
    constitution_version: constRef.version ?? null,
  };

  // Resolve public keys
  const pubKeyEntries = entries.filter(
    (e) => e.entryName.startsWith(EXPECTED_PREFIX) && e.entryName.endsWith(".pub"),
  );

  function resolveKey(keyId: string): Buffer | null {
    if (!keyId) return null;
    const entry = pubKeyEntries.find((e) => {
      const stem = e.entryName.slice(EXPECTED_PREFIX.length, -4); // strip prefix and .pub
      return stem === keyId;
    });
    return entry ? entry.getData() : null;
  }

  // Step 2: Receipt schema and integrity (fingerprint and signature results are reported separately)
  const receiptSigBlock = (receipt.receipt_signature ?? {}) as Record<string, unknown>;
  const receiptKeyId = receiptSigBlock.key_id as string ?? "";
  const receiptPubKeyData = resolveKey(receiptKeyId) ?? pubKeyEntries[0]?.getData();

  // One verifyReceipt call supplies steps 2, 3 and 6, so the schema verdict,
  // fingerprint and signature all come from a single canonical profile
  // (spec §3.1, or legacy TS key order for historical receipts) and the
  // receipt schema is evaluated once.
  let receiptPubKey: KeyObject | undefined;
  let receiptKeyError = false;
  if (receiptSigBlock.signature && receiptPubKeyData) {
    try {
      receiptPubKey = createPublicKey({
        key: receiptPubKeyData.toString("utf-8"),
        format: "pem",
        type: "spki",
      });
    } catch {
      receiptKeyError = true;
    }
  }
  const receiptResult = verifyReceipt(receipt, receiptPubKey);
  // Structured per-check errors from that single result (never text-filtered).
  const byCheck = receiptResult.errors_by_check ?? {};
  const groupErrors = (...names: string[]): string[] => names.flatMap((n) => byCheck[n] ?? []);

  // Schema plus every other standalone receipt integrity check (content
  // hashes, status/counts, timestamp, manifest semantics, and any check added
  // later). Only fingerprint and signature results have their own steps, so
  // the 8-step contract is kept and no structured failure is dropped.
  const schemaErrors = Object.entries(byCheck)
    .filter(([name]) => name !== "fingerprint" && name !== "signature")
    .flatMap(([, errs]) => errs);
  if (schemaErrors.length === 0) {
    checks.push({ name: "Receipt schema", passed: true, detail: "Schema and receipt integrity checks valid" });
  } else {
    const detail = schemaErrors.join("; ");
    checks.push({ name: "Receipt schema", passed: false, detail });
    errors.push(...schemaErrors);
  }

  // Step 3: Receipt fingerprint. The lenient verdict keeps its historical
  // contract (short receipt_fingerprint only); strict also requires the
  // full_fingerprint result from the same verifyReceipt profile.
  let shortFingerprintOk = false;
  try {
    const { receipt_fingerprint: computed16 } =
      computeFingerprints(receipt, receiptResult.canonical_profile);
    const expected16 = String(receipt.receipt_fingerprint ?? "");
    const fingerprintErrors = groupErrors("fingerprint");
    shortFingerprintOk = computed16 === expected16;
    if (shortFingerprintOk && fingerprintErrors.length === 0) {
      checks.push({ name: "Receipt fingerprint", passed: true, detail: `Fingerprint intact: ${expected16}` });
    } else {
      const detail = shortFingerprintOk
        ? fingerprintErrors.join("; ")
        : `Mismatch: computed ${computed16}, expected ${expected16}`;
      checks.push({ name: "Receipt fingerprint", passed: false, detail });
      errors.push(`Receipt fingerprint mismatch: ${detail}`);
    }
  } catch (e) {
    checks.push({ name: "Receipt fingerprint", passed: false, detail: `Computation failed: ${e}` });
    errors.push(`Receipt fingerprint error: ${e}`);
  }

  // Receipt authentication, from the same verifyReceipt result (reported as step 6).
  const receiptSigErrors = receiptPubKey && !receiptKeyError ? byCheck.signature ?? [] : null;
  const receiptAuthenticated =
    Boolean(receiptSigBlock.signature) && receiptSigErrors !== null && receiptSigErrors.length === 0;
  const receiptActualKeyId = receiptAuthenticated ? safeKeyId(receiptPubKey) : null;

  // Step 4: Constitution signature
  const constitutionEntry = zip.getEntry("constitution.yaml")!;
  const constitutionText = constitutionEntry.getData().toString("utf-8");
  let constitution: Constitution | null = null;
  let constitutionVerified = false;
  /** Computed key_id of the bundled key that verified the author signature. */
  let authorKeyId: string | null = null;

  try {
    const constData = yaml.load(constitutionText) as Record<string, unknown>;
    constitution = parseConstitution(constData);
  } catch (e) {
    checks.push({ name: "Constitution signature", passed: false, detail: `Failed to load: ${e}` });
    errors.push(`Constitution load failed: ${e}`);
  }

  if (constitution) {
    const constSig = constitution.provenance?.signature;
    if (constSig && constSig.value) {
      const constKeyId = constSig.key_id ?? "";
      const constPubKeyData = resolveKey(constKeyId) ?? receiptPubKeyData;
      if (constPubKeyData) {
        try {
          const pubKey = createPublicKey({
            key: constPubKeyData.toString("utf-8"),
            format: "pem",
            type: "spki",
          });
          const valid = verifyConstitutionSignature(constitution, pubKey);
          if (valid) {
            constitutionVerified = true;
            authorKeyId = safeKeyId(pubKey);
            checks.push({
              name: "Constitution signature",
              passed: true,
              detail: `Valid (signed by: ${constSig.signed_by ?? "unknown"})`,
            });
          } else {
            checks.push({ name: "Constitution signature", passed: false, detail: "Ed25519 signature verification failed" });
            errors.push("Constitution signature verification failed");
          }
        } catch (e) {
          checks.push({ name: "Constitution signature", passed: false, detail: `Verification error: ${e}` });
          errors.push(`Constitution signature error: ${e}`);
        }
      } else {
        checks.push({ name: "Constitution signature", passed: false, detail: "No matching public key in bundle" });
        errors.push("No matching public key for constitution signature");
      }
    } else {
      checks.push({ name: "Constitution signature", passed: false, detail: "Constitution has no signature" });
      errors.push("Constitution is not signed");
    }
  }

  // Step 5: Provenance chain
  let revisionLinkage: BundleRevisionLinkage;
  if (constitution) {
    const link = classifyProvenance(receipt, constitution, constitutionVerified, authorKeyId, receiptAuthenticated);
    revisionLinkage = link.linkage;
    checks.push({ name: "Provenance chain", passed: link.passed, detail: link.detail });
    errors.push(...link.errors);
  } else {
    revisionLinkage = {
      classification: "unchecked",
      exact_revision_reference: false,
      author_signature_verified: false,
      receipt_signature_verified: receiptAuthenticated,
      author_key_id: null,
      runtime_signature_verification: runtimeSignatureVerification(receipt.constitution_ref).value,
      author_signature_matches: null,
      author_signature_scheme: null,
    };
    checks.push({ name: "Provenance chain", passed: false, detail: "Cannot verify: constitution failed to load" });
  }

  // Step 6: Receipt signature (from the same verifyReceipt result as steps 2-3)
  if (receiptSigBlock.signature) {
    if (receiptPubKeyData) {
      if (receiptKeyError || !receiptPubKey || receiptSigErrors === null) {
        checks.push({ name: "Receipt signature", passed: false, detail: "Signature verification error" });
        errors.push("Receipt signature verification error");
      } else if (receiptSigErrors.length === 0) {
        checks.push({ name: "Receipt signature", passed: true, detail: "Ed25519 signature valid" });
      } else {
        checks.push({
          name: "Receipt signature",
          passed: false,
          detail: `Ed25519 signature verification failed: ${receiptSigErrors.join("; ")}`,
        });
        errors.push("Receipt signature verification failed");
      }
    } else {
      checks.push({ name: "Receipt signature", passed: false, detail: "No public key available" });
      errors.push("No public key for receipt signature verification");
    }
  } else {
    checks.push({ name: "Receipt signature", passed: false, detail: "Receipt has no signature" });
    errors.push("Receipt is not signed");
  }

  // Step 7: Approval verification (embedded constitution `approval` block)
  let approvalEvidence: BundleApprovalEvidence | undefined;
  if (constitution) {
    const bundleKeys: KeyObject[] = [];
    for (const e of pubKeyEntries) {
      try {
        const k = createPublicKey({ key: e.getData().toString("utf-8"), format: "pem", type: "spki" });
        if (isEd25519Key(k, "public")) bundleKeys.push(k);
      } catch {
        // Unparseable key files cannot authenticate anything; ignored here.
      }
    }
    const approval = verifyEmbeddedApproval({
      constitution,
      constitutionVerified,
      authorKeyId,
      receiptKeyId: receiptActualKeyId,
      receipt,
      bundleKeys,
      trustedKeyIds,
    });
    approvalEvidence = approval.evidence;
    checks.push({ name: "Approval verification", passed: approval.passed, detail: approval.detail });
    errors.push(...approval.errors);
  } else {
    checks.push({
      name: "Approval verification",
      passed: false,
      detail: "Cannot verify: constitution failed to load",
    });
  }

  // Step 8: Trust anchor (SAN-403)
  // Constitution is single-sig only: its declared key_id, plus the computed
  // key_id of the bundled key that actually verified it when they differ.
  // An approval is pinned by the computed key_id of the key that verified the
  // approval signature (never by ids the artifact declares). The anchor is a
  // flat key set: membership shows a key is trusted, not which role it holds.
  const constitutionKeyIds: string[] = [];
  if (constitution) {
    const constSig = constitution.provenance?.signature;
    if (constSig?.key_id) {
      constitutionKeyIds.push(constSig.key_id);
    }
    if (authorKeyId && !constitutionKeyIds.includes(authorKeyId)) {
      constitutionKeyIds.push(authorKeyId);
    }
  }
  const approverKeyId = approvalEvidence?.approver_key_id ?? null;

  if (trustedKeyIds !== null) {
    trustAnchored = true;
    const untrusted: Array<[string, string]> = [];
    if (receiptKeyId && !trustedKeyIds.has(receiptKeyId)) {
      untrusted.push(["receipt", receiptKeyId]);
    }
    for (const cid of constitutionKeyIds) {
      if (!trustedKeyIds.has(cid)) {
        untrusted.push(["constitution", cid]);
      }
    }
    if (approverKeyId && !trustedKeyIds.has(approverKeyId)) {
      untrusted.push(["approver", approverKeyId]);
    }
    if (untrusted.length > 0) {
      const detail = untrusted
        .map(([role, kid]) => `${role} key_id ${kid.slice(0, 16)}... not in trust anchor`)
        .join("; ");
      checks.push({ name: "Trust anchor", passed: false, detail });
      for (const [role, kid] of untrusted) {
        errors.push(`Trust anchor: ${role} key_id ${kid.slice(0, 16)}... not in trust anchor`);
      }
    } else {
      const nConst = constitutionKeyIds.length;
      const nAnchor = trustedKeyIds.size;
      const approverPart = approverKeyId ? " + approver key_id" : "";
      checks.push({
        name: "Trust anchor",
        passed: true,
        detail:
          `Receipt + ${nConst} constitution key_id(s)${approverPart} all in trust anchor (${nAnchor} keys total; ` +
          "flat key set: membership shows each key is trusted, not which role it may sign for)",
      });
    }
  } else {
    checks.push({
      name: "Trust anchor",
      passed: true,
      detail:
        "WARNING: no trust anchor supplied; verdict is self-consistent only. " +
        "Pass trustedKeyIds or set SANNA_TRUSTED_KEY_IDS for an authoritative verdict.",
    });
    // trustAnchored stays false (initialized above)
  }

  // Compute verdict. Lenient keeps its historical contract: bundle structure
  // (always passed once here) and the short receipt fingerprint.
  const valid = strict ? checks.every((c) => c.passed) : shortFingerprintOk;

  return {
    valid,
    checks,
    receipt_summary: receiptSummary,
    errors,
    trust_anchored: trustAnchored,
    revision_linkage: revisionLinkage,
    approval_evidence: approvalEvidence,
  };
}

// ── Internal helpers ─────────────────────────────────────────────────

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function normalizeSignatureValue(v: string): string {
  return v.replace(/[\t\n\r ]/g, "");
}

/** Computed key_id of an Ed25519 key, or null for any other key material. */
function safeKeyId(key: KeyObject | undefined | null): string | null {
  return key && isEd25519Key(key) ? getKeyId(key) : null;
}

interface StepOutcome {
  passed: boolean;
  detail: string;
  errors: string[];
}

const CONSTITUTION_SIG_V2 = "constitution_sig_v2";

/**
 * Runtime author-signature verification as claimed by the receipt
 * (constitution_ref.signature_verified); see BundleRuntimeSignatureVerification.
 * Python emits false when no author key was configured and the TS emitter
 * emits null for the same situation, so neither is a contradiction.
 */
function runtimeSignatureVerification(
  ref: unknown,
): { value: BundleRevisionLinkage["runtime_signature_verification"]; problem: string | null } {
  if (!isPlainObject(ref) || ref.signature_verified === undefined) return { value: "not_declared", problem: null };
  const recorded = ref.signature_verified;
  if (recorded === true) return { value: "verified", problem: null };
  if (recorded === null || recorded === false || recorded === "no_signature") return { value: "unchecked", problem: null };
  return {
    value: "unchecked",
    problem: `constitution_ref.signature_verified has an unsupported value ${JSON.stringify(recorded)}`,
  };
}

function runtimeText(runtime: BundleRevisionLinkage["runtime_signature_verification"], recorded: unknown): string {
  switch (runtime) {
    case "verified":
      return "the receipt claims its generator verified the author signature at runtime (a claim, not re-executed here)";
    case "unchecked":
      return (
        `the receipt records no verified runtime author-signature check (signature_verified=${JSON.stringify(recorded)}); ` +
        "a copied signature value alone does not show it was checked at runtime"
      );
    default:
      return "the receipt does not declare runtime author-signature verification (signature_verified absent)";
  }
}

/**
 * Step 5: classify how the receipt's constitution_ref links to the bundled
 * constitution (see BundleProvenanceLinkage / BundleRevisionLinkage).
 *
 * As in Python, an explicit runtime declaration of no verified check
 * (signature_verified false/null/"no_signature") makes the primary
 * classification "unchecked" even when the offline checks succeed; those
 * offline results stay in the other fields and such a non-contradicting
 * reference still passes. The runtime claim never makes a reference a
 * mismatch on its own. When the receipt carries an author
 * signature value, every signature metadata field it declares (key_id,
 * scheme, signed_by, signed_at) must agree with the bundled signature block;
 * key_id is compared with the computed id of the key that verified the
 * constitution when available. Without a signature value only key_id is
 * compared (an explicit standalone claim); historical references may carry
 * other metadata such as scheme without naming any revision. Exact linkage
 * requires a verified constitution_sig_v2 author signature AND a verified
 * receipt signature. verifyReceiptRevisionLinkage is not reused: it accepts
 * only v2 under a caller-trusted key and requires signature_verified=true,
 * whereas bundles must keep classifying historical evidence.
 */
function classifyProvenance(
  receipt: Record<string, unknown>,
  constitution: Constitution,
  constitutionVerified: boolean,
  authorKeyId: string | null,
  receiptAuthenticated: boolean,
): StepOutcome & { linkage: BundleRevisionLinkage } {
  const sig = constitution.provenance?.signature ?? null;
  const bundledValue = typeof sig?.value === "string" ? normalizeSignatureValue(sig.value) : "";
  const bundledScheme = bundledValue !== "" && typeof sig?.scheme === "string" ? sig.scheme : null;
  const ref = receipt.constitution_ref;
  const runtime = runtimeSignatureVerification(ref);
  const linkage: BundleRevisionLinkage = {
    classification: "mismatch",
    exact_revision_reference: false,
    author_signature_verified: constitutionVerified,
    receipt_signature_verified: receiptAuthenticated,
    author_key_id: authorKeyId,
    runtime_signature_verification: runtime.value,
    author_signature_matches: null,
    author_signature_scheme: bundledScheme,
  };
  const done = (classification: BundleProvenanceLinkage, passed: boolean, detail: string, errs: string[] = []) => {
    linkage.classification = classification;
    return { linkage, passed, detail, errors: errs };
  };

  if (!isPlainObject(ref)) {
    const msg = "Receipt has no constitution_ref";
    return done("mismatch", false, msg, [msg]);
  }
  const mismatches: string[] = [];
  const consistent: string[] = [];
  if (runtime.problem) mismatches.push(runtime.problem);

  const receiptHash = typeof ref.policy_hash === "string" ? ref.policy_hash : "";
  if (receiptHash !== constitution.policy_hash) {
    mismatches.push(
      `policy_hash mismatch: receipt has ${receiptHash.slice(0, 16)}..., ` +
      `constitution has ${(constitution.policy_hash ?? "").slice(0, 16)}...`,
    );
  }

  const refSignature = typeof ref.signature === "string" ? normalizeSignatureValue(ref.signature) : "";
  const carried = refSignature !== "";
  if (carried) {
    linkage.author_signature_matches = refSignature === bundledValue;
    if (!linkage.author_signature_matches) {
      mismatches.push(
        "constitution_ref.signature does not match the bundled constitution's author signature " +
          "(the receipt names a different author-signed revision)",
      );
    } else {
      consistent.push("signature");
    }
  }
  if (ref.key_id !== undefined && ref.key_id !== null) {
    const expected = authorKeyId ?? sig?.key_id ?? null;
    if (ref.key_id !== expected) {
      mismatches.push(
        authorKeyId
          ? "constitution_ref.key_id is not the key that verified the constitution signature"
          : "constitution_ref.key_id does not match the constitution's declared author key_id",
      );
    } else {
      consistent.push("key_id");
    }
  }
  if (carried) {
    for (const field of ["scheme", "signed_by", "signed_at"] as const) {
      const value = ref[field];
      if (value === undefined || value === null) continue;
      if (value !== (sig?.[field] ?? null)) {
        mismatches.push(`constitution_ref.${field} does not match the constitution's author signature block`);
      } else {
        consistent.push(field);
      }
    }
  }

  if (mismatches.length > 0) {
    return done("mismatch", false, mismatches.join("; "), mismatches);
  }
  // A non-contradicting reference to this constitution's authenticated v2
  // author signature (any declared scheme already matched the bundled one).
  linkage.exact_revision_reference = carried && constitutionVerified && bundledScheme === CONSTITUTION_SIG_V2;

  const runtimeClaim = runtimeText(runtime.value, ref.signature_verified);
  const consistentText =
    consistent.length > 0 ? `; declared ${consistent.join(", ")} consistent with the constitution` : "";
  if (!carried && runtime.value !== "unchecked") {
    return done(
      "policy_hash_only",
      true,
      "policy_hash matches (narrow policy hash only): the receipt carries no author signature value, so it " +
        `does not identify an exact author-signed revision${consistentText}; ${runtimeClaim}`,
    );
  }

  if (carried && (!constitutionVerified || !receiptAuthenticated)) {
    const why = [
      constitutionVerified ? null : "the constitution signature did not verify",
      receiptAuthenticated ? null : "the receipt signature did not verify",
    ]
      .filter((s): s is string => s !== null)
      .join(" and ");
    const msg =
      `Declared revision reference unchecked: ${why}, so the reference cannot be affirmed offline ` +
      "(policy_hash and declared fields match)";
    return done("unchecked", false, msg, [msg]);
  }

  const keyText = `key_id ${(authorKeyId ?? "unknown").slice(0, 16)}...`;
  if (runtime.value === "unchecked") {
    // Primary classification follows the receipt's explicit runtime
    // declaration (Python parity); offline results are reported alongside
    // and a non-contradicting reference stays valid.
    const offline = carried
      ? `the carried author signature matches this constitution's verified ${bundledScheme ?? "unknown-scheme"} ` +
        `signature (${keyText}) and the receipt signature verified offline`
      : "the receipt carries no author signature value (narrow policy_hash match only)";
    return done(
      "unchecked",
      true,
      `Runtime author-signature verification declared unchecked; ${offline}${consistentText}; ${runtimeClaim}`,
    );
  }
  if (bundledScheme !== CONSTITUTION_SIG_V2) {
    // Historical v1 (or other non-v2) author signature: valid, narrow label.
    return done(
      "policy_hash_only",
      true,
      `policy_hash matches and the authenticated receipt carries this constitution's verified ` +
        `${bundledScheme ?? "unknown-scheme"} author signature (${keyText}), but that signing form omits part ` +
        `of the governed revision content, so this is not exact revision linkage${consistentText}; ${runtimeClaim}`,
    );
  }
  return done(
    "revision_verified",
    true,
    "Exact author-signed revision verified offline: the authenticated receipt carries this constitution's " +
      `verified ${CONSTITUTION_SIG_V2} author signature (${keyText})${consistentText}; ${runtimeClaim}`,
  );
}

// ── Step 7: embedded approval records (constitution `approval` block) ──

const APPROVAL_RECORD_REQUIRED = [
  "status",
  "approver_id",
  "approver_role",
  "approved_at",
  "approval_signature",
  "constitution_version",
  "content_hash",
] as const;
const APPROVAL_RECORD_FIELDS = new Set<string>([...APPROVAL_RECORD_REQUIRED, "previous_version_hash"]);
/** Fields of the receipt-side record (receipt schema constitution_approval, approved variant). */
const RECEIPT_APPROVAL_FIELDS = [
  "status",
  "approver_id",
  "approver_role",
  "approved_at",
  "constitution_version",
  "content_hash",
] as const;
const HEX64_RE = /^[a-f0-9]{64}$/;
const APPROVAL_STATUSES = new Set(["approved", "pending", "revoked"]);

/** Why a record does not match the pinned ApprovalRecord schema, or null. */
function approvalRecordProblem(rec: unknown): string | null {
  if (!isPlainObject(rec)) return "record is not an object";
  for (const k of Object.keys(rec)) {
    if (!APPROVAL_RECORD_FIELDS.has(k)) return `unexpected field '${k}'`;
  }
  for (const k of APPROVAL_RECORD_REQUIRED) {
    if (typeof rec[k] !== "string" || (k !== "approval_signature" && rec[k] === "")) {
      return `field '${k}' must be a non-empty string`;
    }
  }
  if (!APPROVAL_STATUSES.has(rec.status as string)) return `unknown status '${String(rec.status)}'`;
  if (!HEX64_RE.test(rec.content_hash as string)) return "content_hash must be 64 lowercase hex characters";
  const prev = rec.previous_version_hash;
  if (prev !== undefined && prev !== null && (typeof prev !== "string" || !HEX64_RE.test(prev))) {
    return "previous_version_hash must be 64 lowercase hex characters or null";
  }
  return null;
}

/** Domain-separation tag of the Python embedded exact-revision content_hash. */
const EXACT_REVISION_BINDING = "sanna.constitution.approval.revision.v1";

/**
 * Exact-revision digest of the Python embedded approval format:
 * SHA-256(Sanna Canonical JSON({binding, revision})) where revision is the v2
 * signable form with only provenance.signature.value restored from the parsed
 * constitution. Sanna Canonical JSON sorts property names by UTF-8 byte
 * (code point) order, as Python canonical_json_bytes does. Null when the
 * material cannot be built (e.g. a property name that is not valid Unicode).
 */
function exactRevisionDigest(constitution: Constitution): string | null {
  try {
    const material = constitutionToSignableDict(constitution, 2);
    const prov = material.provenance;
    const signatureBlock = isPlainObject(prov) ? prov.signature : null;
    if (isPlainObject(signatureBlock)) {
      signatureBlock.value = constitution.provenance.signature?.value ?? null;
    }
    return hashReceiptObj({ binding: EXACT_REVISION_BINDING, revision: material }, RECEIPT_CANONICAL_PROFILE);
  } catch {
    return null;
  }
}

/** Narrow policy hashes a legacy record may have been bound to. */
function legacyPolicyHashes(constitution: Constitution): Set<string> {
  const hashes = new Set<string>();
  if (typeof constitution.policy_hash === "string" && constitution.policy_hash !== "") {
    hashes.add(constitution.policy_hash);
  }
  try {
    hashes.add(computeConstitutionHash(constitution));
  } catch {
    // Content that cannot be hashed has no core hash to compare.
  }
  return hashes;
}

/**
 * Spec §5.5 signing material of an embedded ApprovalRecord, as the Python
 * signer builds it: status, approver_id, approver_role, approved_at,
 * approval_signature "", constitution_version, content_hash, plus
 * previous_version_hash only when non-null (a null value is omitted), as
 * Sanna Canonical JSON (UTF-8 key order).
 */
function approvalSigningMaterial(rec: Record<string, unknown>): Buffer {
  const material: Record<string, unknown> = {
    status: rec.status,
    approver_id: rec.approver_id,
    approver_role: rec.approver_role,
    approved_at: rec.approved_at,
    approval_signature: "",
    constitution_version: rec.constitution_version,
    content_hash: rec.content_hash,
  };
  if (rec.previous_version_hash !== undefined && rec.previous_version_hash !== null) {
    material.previous_version_hash = rec.previous_version_hash;
  }
  return Buffer.from(canonicalizeReceipt(material, RECEIPT_CANONICAL_PROFILE), "utf-8");
}

const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

/**
 * Authenticate the record's approval_signature against EVERY bundled Ed25519
 * key (an approver key shared with the author or receipt signer is valid key
 * evidence; distinctness is reported separately, never required).
 *  - verified: some bundled key verifies it.
 *  - failed: the signature encoding is evidently malformed (not base64 of a
 *    64-byte Ed25519 signature), or a candidate key beyond the actually
 *    verified author and receipt keys was supplied and nothing verifies.
 *  - unavailable: no signature, or no key verifies and the only keys supplied
 *    are the verified author/receipt keys, i.e. the approver key is missing.
 */
function authenticateApprover(
  rec: Record<string, unknown>,
  keys: readonly KeyObject[],
  verifiedRoleKeyIds: ReadonlySet<string>,
): { auth: BundleApproverAuthentication; key: KeyObject | null; diagnostic: string | null } {
  const signature = normalizeSignatureValue(rec.approval_signature as string);
  if (signature === "") {
    return { auth: "unavailable", key: null, diagnostic: "the approval record carries no approval signature" };
  }
  if (!BASE64_RE.test(signature) || Buffer.from(signature, "base64").length !== 64) {
    return {
      auth: "failed",
      key: null,
      diagnostic: "the approval signature is not a base64-encoded 64-byte Ed25519 signature",
    };
  }
  const material = approvalSigningMaterial(rec);
  for (const key of keys) {
    try {
      if (verifyEd25519(material, signature, key)) return { auth: "verified", key, diagnostic: null };
    } catch {
      // Does not verify under this key.
    }
  }
  const candidates = keys.filter((k) => {
    const id = safeKeyId(k);
    return id === null || !verifiedRoleKeyIds.has(id);
  });
  if (candidates.length === 0) {
    return {
      auth: "unavailable",
      key: null,
      diagnostic:
        "missing approver public key: no bundled key verifies the approval signature and the bundle supplies " +
        "no key beyond the verified author/receipt keys",
    };
  }
  return {
    auth: "failed",
    key: null,
    diagnostic: "the approval signature does not verify under any public key in the bundle",
  };
}

interface ApprovalInput {
  constitution: Constitution;
  constitutionVerified: boolean;
  authorKeyId: string | null;
  /** Computed key_id of the key that verified the receipt, or null. */
  receiptKeyId: string | null;
  receipt: Record<string, unknown>;
  bundleKeys: readonly KeyObject[];
  /** The supplied flat trust set, or null when no anchor was supplied. */
  trustedKeyIds: ReadonlySet<string> | null;
}

/**
 * Step 7. An absent (or record-free) approval block keeps the historical
 * "not required" pass. For a present block the current (last) record of the
 * embedded ApprovalRecord format is evaluated, and accepted only when all of:
 *  - status is "approved" (pending/revoked records fail);
 *  - content_hash is the exact-revision digest of this constitution
 *    (scope exact_revision). A record for an earlier revision, e.g. one left
 *    stale by an author re-sign, does not match and fails. A content_hash
 *    equal to the narrow policy hash (scope legacy_core_policy) is reported
 *    as historical-only and fails: it does not identify an exact revision;
 *  - the author signature verified (step 4) under constitution_sig_v2;
 *  - the approval signature verifies under a bundled key, identified by its
 *    computed key_id (never by the approver_id label). Whether that key is
 *    trusted is decided by the trust anchor (step 8).
 * Records outside the supported format (unknown fields, statuses or block
 * shapes) fail explicitly. Earlier records are history and not evaluated.
 * The receipt's constitution_ref.constitution_approval is a separate
 * historical observation and is reported as a diagnostic only.
 */
function verifyEmbeddedApproval(input: ApprovalInput): StepOutcome & { evidence: BundleApprovalEvidence } {
  const { constitution, constitutionVerified, authorKeyId, receiptKeyId, receipt, bundleKeys, trustedKeyIds } = input;
  const evidence: BundleApprovalEvidence = {
    status: null,
    scope: null,
    approver_authentication: "not_evaluated",
    approver_key_id: null,
    shared_key_roles: [],
    approver_key_distinct: null,
    approval_trust_anchored: null,
    approver_id: null,
    record_count: 0,
    receipt_record_agrees: null,
  };
  const pass = (detail: string) => ({ passed: true, detail, errors: [] as string[], evidence });
  // Any failure is for present approval evidence the anchor cannot establish.
  const fail = (msg: string) => {
    evidence.approval_trust_anchored = false;
    return { passed: false, detail: msg, errors: [`Approval verification: ${msg}`], evidence };
  };

  const approval = constitution.approval;
  if (approval === undefined || approval === null) {
    return pass("Constitution has no approval block (not required)");
  }
  if (isPlainObject(approval) && (approval.records === undefined || approval.records === null)) {
    const populated = Object.keys(approval).filter((k) => k !== "records" && approval[k] != null);
    if (populated.length === 0) return pass("Constitution approval block has no records (not required)");
  }
  if (!isPlainObject(approval) || !Array.isArray(approval.records)) {
    return fail("Unsupported approval block format (expected an object with a records list)");
  }
  const records = approval.records as unknown[];
  evidence.record_count = records.length;
  if (records.length === 0) {
    return pass("Constitution approval block has no records (not required)");
  }

  const current = records[records.length - 1];
  const problem = approvalRecordProblem(current);
  if (problem !== null) {
    return fail(`Unsupported or malformed current approval record (${problem}); not evaluated`);
  }
  const rec = current as Record<string, unknown>;
  evidence.status = rec.status as string;
  evidence.approver_id = rec.approver_id as string;

  // Scope: which revision content_hash binds.
  const exactDigest = exactRevisionDigest(constitution);
  let scope: BundleApprovalScope;
  if (exactDigest !== null && rec.content_hash === exactDigest) scope = "exact_revision";
  else if (legacyPolicyHashes(constitution).has(rec.content_hash as string)) scope = "legacy_core_policy";
  else scope = "unbound";
  evidence.scope = scope;

  // Approver authentication by an actual bundled key.
  const verifiedRoleKeyIds = new Set([authorKeyId, receiptKeyId].filter((k): k is string => k !== null));
  const { auth, key, diagnostic: authDiagnostic } = authenticateApprover(rec, bundleKeys, verifiedRoleKeyIds);
  evidence.approver_authentication = auth;
  if (key) {
    const approverKeyId = getKeyId(key);
    evidence.approver_key_id = approverKeyId;
    const roles: BundleSharedKeyRole[] = [];
    if (authorKeyId !== null && approverKeyId === authorKeyId) roles.push("constitution_author");
    if (receiptKeyId !== null && approverKeyId === receiptKeyId) roles.push("receipt_signer");
    evidence.shared_key_roles = roles;
    evidence.approver_key_distinct =
      roles.length > 0 ? false : authorKeyId !== null && receiptKeyId !== null ? true : null;
  }

  // Diagnostic only: the receipt's own historical observation of the approval.
  const ref = isPlainObject(receipt.constitution_ref) ? receipt.constitution_ref : null;
  const claim = ref ? ref.constitution_approval : undefined;
  if (claim !== undefined && claim !== null) {
    evidence.receipt_record_agrees =
      isPlainObject(claim) &&
      Object.keys(claim).length === RECEIPT_APPROVAL_FIELDS.length &&
      RECEIPT_APPROVAL_FIELDS.every((f) => f in claim && claim[f] === rec[f]);
  }

  const who = evidence.approver_key_id
    ? `approver key_id ${evidence.approver_key_id.slice(0, 16)}..., approver_id label '${evidence.approver_id}'`
    : `approver_id label '${evidence.approver_id}'`;
  let keysText = "";
  if (evidence.approver_key_id) {
    if (evidence.shared_key_roles.length > 0) {
      const names = evidence.shared_key_roles.map((r) => (r === "constitution_author" ? "constitution author" : "receipt signing"));
      keysText = `; the approver key is also the ${names.join(" and ")} key`;
    } else if (evidence.approver_key_distinct === true) {
      keysText =
        "; the approver key differs from the verified author and receipt keys (key distinctness only; a flat " +
        "trust set does not establish separate identities)";
    } else {
      keysText = "; key distinctness from the author/receipt keys could not be established";
    }
  }
  let receiptText = "";
  if (evidence.receipt_record_agrees === true) {
    receiptText = "; the receipt's recorded constitution_approval agrees (diagnostic)";
  } else if (evidence.receipt_record_agrees === false) {
    receiptText =
      "; the receipt's recorded constitution_approval differs (a separate historical runtime observation; diagnostic only)";
  }
  const history = records.length - 1;
  const historyText = history > 0 ? `; ${history} earlier record(s) are history and were not evaluated` : "";

  const problems: string[] = [];
  if (rec.status !== "approved") {
    problems.push(`current approval record status is '${String(rec.status)}', so the constitution is not approved`);
  }
  if (scope === "legacy_core_policy") {
    problems.push(
      "content_hash is the narrow policy hash (legacy core-policy approval): historical-only, it does not bind " +
        "this exact author-signed revision and is not accepted",
    );
  } else if (scope === "unbound") {
    problems.push(
      "content_hash does not match this exact author-signed revision (an approval of a different or earlier " +
        "revision, e.g. stale after the author re-signed, or an unsupported content_hash format)",
    );
  }
  const scheme = constitution.provenance?.signature?.scheme ?? null;
  if (!constitutionVerified) {
    problems.push("the constitution's author signature did not verify, so there is no authenticated revision to approve");
  } else if (scheme !== CONSTITUTION_SIG_V2) {
    problems.push(
      `the author signature is ${scheme ?? "of unknown scheme"}; exact-revision approval requires a verified ` +
        `${CONSTITUTION_SIG_V2} author signature`,
    );
  }
  if (auth !== "verified") {
    problems.push(authDiagnostic ?? "the approver could not be authenticated");
  }

  if (problems.length > 0) {
    return fail(`${problems.join("; ")} (${who})${keysText}${receiptText}${historyText}`);
  }
  // Exact approval verified (independently of strict/lenient mode). Anchored
  // only when the supplied flat trust set contains the verified author key
  // and the actual approver key (key membership, not identities).
  evidence.approval_trust_anchored =
    trustedKeyIds !== null &&
    authorKeyId !== null &&
    evidence.approver_key_id !== null &&
    trustedKeyIds.has(authorKeyId) &&
    trustedKeyIds.has(evidence.approver_key_id);
  return pass(
    `Approved exact revision: content_hash binds this ${CONSTITUTION_SIG_V2} author-signed revision and the ` +
      `approval signature verified (${who})${keysText}${receiptText}${historyText}. Approver key trust is ` +
      "decided by the trust anchor step",
  );
}
