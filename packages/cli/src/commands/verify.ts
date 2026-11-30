import { Command } from "commander";
import { readFileSync } from "node:fs";
import {
  verifyReceipt,
  loadPublicKey,
  loadConstitution,
  verifyConstitutionSignature,
  verifyConstitutionApproval,
  isConstitutionApprovalEnvelope,
  inspectApprovalSidecar,
  verifyReceiptRevisionLinkage,
  approvalChainVerdict,
  classifyEmbeddedApprovalClaim,
} from "@sanna-ai/core";
import type {
  Constitution,
  ApprovalChainVerdict,
  ReceiptRevisionLinkage,
} from "@sanna-ai/core";
import type { KeyObject } from "node:crypto";
import { decodeReceiptUtf8, parseReceiptJson, ReceiptNumberError } from "../receipt-json.js";

function toList(v: string | string[] | undefined): string[] {
  if (v === undefined) return [];
  return (Array.isArray(v) ? v : [v]).filter((p) => p !== "");
}

interface ApprovalChainResult {
  /** verified_chain is the only verdict that exits 0. */
  verdict: ApprovalChainVerdict;
  /** State of the approval sidecar itself (standalone authentication). */
  approval_state: string | null;
  /** Receipt → current author-signed revision linkage, when evaluated. */
  linkage: ReceiptRevisionLinkage | null;
}

interface VerifyResult {
  /** Overall verdict for everything requested; drives the exit status. */
  valid: boolean;
  /** Receipt-only integrity verdict (schema, signature, fingerprint, ...). */
  receipt_valid: boolean;
  errors: string[];
  warnings: string[];
  checks_performed: string[];
  constitution_valid: boolean | null;
  /** Standalone approval authentication against the current revision. */
  approval_valid: boolean | null;
  approval_chain: ApprovalChainResult | null;
}

const CHAIN_FAILURE_TEXT: Partial<Record<ApprovalChainVerdict, string>> = {
  missing_linkage:
    "the receipt does not reference an exact author-signed revision (it records only " +
    "document_id/policy_hash, e.g. a historical receipt), so it cannot be linked to the approval",
  unauthenticated_linkage:
    "the receipt's constitution reference is not authenticated by the trusted receipt key " +
    "(--public-key), so exact revision linkage cannot be claimed",
  mismatched_linkage:
    "the receipt is bound to a different constitution revision than the approved current revision",
};

export async function runVerify(
  file: string,
  options: {
    publicKey?: string;
    constitution?: string;
    constitutionPublicKey?: string;
    /** Trusted, eligible approver public keys (repeatable). */
    approverPublicKey?: string | string[];
    /** Revision-bound approval sidecar to verify against --constitution. */
    approvalFile?: string;
    strict?: boolean;
    format?: string;
  },
): Promise<void> {
  let receipt: Record<string, unknown>;
  try {
    // Strict UTF-8; rejects duplicate object member names (any depth),
    // non-integers and integers this reader cannot hold and serialize
    // exactly (spec §3.2) before verification.
    receipt = parseReceiptJson(decodeReceiptUtf8(readFileSync(file))) as Record<string, unknown>;
  } catch (e) {
    if (e instanceof ReceiptNumberError) {
      console.error(`Error: Unsupported number in receipt: ${e.message}`);
    } else {
      console.error(`Error: Invalid JSON in receipt: ${e}`);
    }
    process.exitCode = 1;
    return;
  }

  const result: VerifyResult = {
    valid: true,
    receipt_valid: true,
    errors: [],
    warnings: [],
    checks_performed: [],
    constitution_valid: null,
    approval_valid: null,
    approval_chain: null,
  };

  // ── Stage 1: Receipt verification ──────────────────────────────────
  // A --public-key that cannot be used (e.g. a legitimate Ed448/RSA/ECDSA
  // key) fails the signature check but does not abort: the remaining
  // integrity, constitution and approval stages still run and the normal
  // verification document (JSON or summary) is emitted with a nonzero exit.
  let publicKey;
  let publicKeyError: string | null = null;
  try {
    publicKey = options.publicKey ? loadPublicKey(options.publicKey) : undefined;
  } catch (e) {
    publicKeyError = `Failed to load --public-key: ${(e as Error).message}`;
    console.error(`Error: ${publicKeyError}`);
    result.checks_performed.push("signature");
    result.errors.push(publicKeyError);
    result.valid = false;
  }
  // --strict reaches core: full pinned schema, exact fingerprint/content-hash
  // comparisons and all three nested gateway triad digest formats.
  const receiptResult = verifyReceipt(receipt, publicKey, { strict: options.strict === true });

  result.checks_performed.push(...receiptResult.checks_performed);
  result.errors.push(...receiptResult.errors);
  result.warnings.push(
    ...receiptResult.warnings.filter(
      // A key was supplied but refused; "no public key provided" would mislead.
      (w) => !(publicKeyError && w.startsWith("Signature present but no public key provided")),
    ),
  );
  result.receipt_valid = !publicKeyError && receiptResult.valid;
  if (!receiptResult.valid) result.valid = false;

  // ── Stage 2: Strict mode enforcement ───────────────────────────────
  if (options.strict) {
    if (!options.publicKey) {
      result.errors.push("Strict mode: --public-key is required");
      result.valid = false;
    }
    if (!receipt.receipt_signature) {
      result.errors.push("Strict mode: receipt is not signed");
      result.valid = false;
    }
  }

  // ── Stage 3: Constitution chain verification ───────────────────────
  let loadedConstitution: Constitution | null = null;
  if (options.constitution) {
    result.checks_performed.push("constitution_chain");

    try {
      const constitution = loadConstitution(options.constitution);
      loadedConstitution = constitution;

      // Verify constitution signature if key provided
      if (options.constitutionPublicKey) {
        const constPubKey = loadPublicKey(options.constitutionPublicKey);
        const sigValid = verifyConstitutionSignature(constitution, constPubKey);
        if (sigValid) {
          result.constitution_valid = true;
        } else {
          result.errors.push("Constitution signature verification failed");
          result.constitution_valid = false;
          result.valid = false;
        }
      } else if (constitution.provenance.signature?.value) {
        result.warnings.push("Constitution is signed but no --constitution-public-key provided for verification");
        result.constitution_valid = null;
      }

      // Verify policy_hash binding
      const constRef = receipt.constitution_ref as Record<string, unknown> | undefined;
      if (constRef?.policy_hash && constitution.policy_hash) {
        if (constRef.policy_hash !== constitution.policy_hash) {
          result.errors.push(
            `Policy hash mismatch: receipt has ${String(constRef.policy_hash).slice(0, 16)}..., ` +
            `constitution has ${constitution.policy_hash.slice(0, 16)}...`,
          );
          result.valid = false;
        }
      } else if (!constRef?.policy_hash) {
        result.warnings.push("Receipt has no constitution_ref.policy_hash to verify against");
      }
    } catch (e) {
      result.errors.push(`Failed to load constitution: ${(e as Error).message}`);
      result.constitution_valid = false;
      result.valid = false;
    }
  }

  // ── Stage 4: Approval chain verification ───────────────────────────
  const approverKeyPaths = toList(options.approverPublicKey);
  if (options.approvalFile || approverKeyPaths.length > 0) {
    result.checks_performed.push("approval_chain");
    verifyApprovalChain(receipt, options, approverKeyPaths, loadedConstitution, publicKey, result);
  }

  // ── Output ─────────────────────────────────────────────────────────
  if (options.format === "json") {
    console.log(JSON.stringify(result, null, 2));
  } else {
    printSummary(receipt, result);
  }

  if (!result.valid) {
    process.exitCode = 1;
  }
}

/**
 * Authoritative approval chain verification. Acceptance is only reported
 * for a revision-bound v2 sidecar verified against the current
 * constitution, a trusted author key and trusted approver keys. Legacy
 * records are diagnostics only and never accepted.
 *
 * The chain (receipt → exact author-signed revision → approval) is only
 * reported as verified when the receipt also verifies under the trusted
 * receipt key and its authenticated constitution_ref names exactly the
 * approved revision. Anything less exits non-zero with a specific verdict.
 */
function verifyApprovalChain(
  receipt: Record<string, unknown>,
  options: { approvalFile?: string; constitution?: string; constitutionPublicKey?: string },
  approverKeyPaths: string[],
  constitution: Constitution | null,
  receiptKey: KeyObject | undefined,
  result: VerifyResult,
): void {
  const chain: ApprovalChainResult = {
    verdict: "approval_not_accepted",
    approval_state: null,
    linkage: null,
  };
  result.approval_chain = chain;
  const refuse = (msg: string) => {
    result.errors.push(msg);
    result.approval_valid = false;
    result.valid = false;
  };

  const embedded = classifyEmbeddedApprovalClaim(receipt);
  let source: unknown;
  if (options.approvalFile) {
    try {
      source = JSON.parse(readFileSync(options.approvalFile, "utf-8"));
    } catch (e) {
      refuse(`Failed to read approval file: ${(e as Error).message}`);
      return;
    }
    if (embedded === "envelope") {
      result.warnings.push(
        "Ignoring approval envelope embedded in receipt constitution_ref.constitution_approval: " +
          "unsupported by the pinned receipt schema; only --approval-file is evaluated",
      );
    }
  } else {
    const constRef = receipt.constitution_ref as Record<string, unknown> | undefined;
    source = constRef?.constitution_approval;
    if (source == null) {
      result.warnings.push("Receipt has no constitution_approval block to verify");
      result.approval_valid = null;
      result.approval_chain = null;
      return;
    }
    if (embedded === "envelope") {
      // The pinned schema admits only {status: unapproved} or a fixed
      // approved record here, and the field is excluded from the receipt
      // fingerprint, so an embedded sidecar is never approval evidence.
      chain.verdict = "unsupported_approval_claim";
      refuse(
        "Receipt embeds a revision-bound approval envelope in constitution_ref.constitution_approval. " +
          "That form is not supported by the pinned receipt schema and the field is excluded from the " +
          "receipt fingerprint, so it cannot establish acceptance. Verify the approval sidecar with --approval-file.",
      );
      return;
    }
  }

  if (!isConstitutionApprovalEnvelope(source)) {
    const diag = inspectApprovalSidecar(source);
    if (diag.format === "legacy") {
      chain.approval_state = "legacy";
      refuse(
        "Legacy approval record is diagnostic only: it is not bound to an author-signed " +
          "constitution revision and cannot establish acceptance",
      );
    } else if (options.approvalFile) {
      chain.approval_state = "invalid";
      refuse("Approval file is not a revision-bound approval envelope");
    } else {
      result.warnings.push(
        "Receipt constitution_approval block is not a revision-bound approval envelope; " +
          "it cannot establish acceptance",
      );
      result.approval_valid = null;
      result.approval_chain = null;
    }
    return;
  }

  if (!options.constitution) {
    refuse("Approval verification requires --constitution (the current author-signed document)");
    return;
  }
  if (!options.constitutionPublicKey) {
    refuse("Approval verification requires --constitution-public-key (the trusted author key)");
    return;
  }
  if (approverKeyPaths.length === 0) {
    refuse("Approval verification requires at least one trusted --approver-public-key");
    return;
  }
  if (!constitution) {
    refuse("Approval verification failed: constitution could not be loaded");
    return;
  }

  try {
    const authorKey = loadPublicKey(options.constitutionPublicKey);
    const approverKeys = approverKeyPaths.map((p) => loadPublicKey(p));
    const v = verifyConstitutionApproval(source, constitution, authorKey, approverKeys);
    chain.approval_state = v.state;
    result.warnings.push(...v.warnings);
    if (v.accepted) {
      result.approval_valid = true;
    } else {
      refuse(`Approval not accepted (${v.state}): ${v.errors.join("; ")}`);
    }

    // Linkage is checked independently (receipt under the trusted receipt
    // key, current revision under the trusted author key) and reported even
    // when the approval itself fails, for inspection.
    const linkage = verifyReceiptRevisionLinkage(receipt, constitution, authorKey, receiptKey);
    chain.linkage = linkage;
    chain.verdict = approvalChainVerdict(v.accepted, linkage);
    result.warnings.push(...linkage.warnings);

    const failure = CHAIN_FAILURE_TEXT[chain.verdict];
    if (v.accepted && failure) {
      // The approval is authentic (approval_valid stays true) but it is not
      // linked to this receipt; never report the chain as valid.
      const detail = linkage.errors.length > 0 ? ` (${linkage.errors.join("; ")})` : "";
      result.errors.push(`Approval chain not established [${chain.verdict}]: ${failure}${detail}`);
      result.valid = false;
    }
  } catch (e) {
    refuse(`Approval verification error: ${(e as Error).message}`);
  }
}

function printSummary(receipt: Record<string, unknown>, result: VerifyResult): void {
  console.log("=".repeat(50));
  console.log("SANNA RECEIPT VERIFICATION");
  console.log("=".repeat(50));
  console.log();
  console.log(`  Status:      ${result.valid ? "VALID" : "INVALID"}`);
  console.log(`  Checks run:  ${result.checks_performed.join(", ")}`);

  // Chain status
  if (result.constitution_valid !== null) {
    console.log(`  Constitution: ${result.constitution_valid ? "VALID" : "INVALID"}`);
  }
  if (result.approval_valid !== null) {
    console.log(`  Approval:     ${result.approval_valid ? "VALID" : "INVALID"}`);
  }
  if (result.approval_chain !== null) {
    const linkage = result.approval_chain.linkage?.verdict ?? "not_evaluated";
    console.log(`  Approval chain: ${result.approval_chain.verdict} (receipt linkage: ${linkage})`);
  }
  console.log();

  if (result.errors.length > 0) {
    console.log("Errors:");
    for (const err of result.errors) {
      console.log(`  [FAIL] ${err}`);
    }
    console.log();
  }

  if (result.warnings.length > 0) {
    console.log("Warnings:");
    for (const warn of result.warnings) {
      console.log(`  [WARN] ${warn}`);
    }
    console.log();
  }

  // SAN-214 Change C: Legacy receipt walkthrough.
  const cvStrForWalkthrough = String(receipt.checks_version ?? "");
  const cvIntForWalkthrough = parseInt(cvStrForWalkthrough, 10);
  const enforcementForWalkthrough = receipt.enforcement as
    Record<string, unknown> | undefined;
  const enforcementActionForWalkthrough = enforcementForWalkthrough?.action as
    string | undefined;

  const hasStatusMismatch = result.errors.some(
    (e) => e.startsWith("Status mismatch"),
  );

  if (
    hasStatusMismatch &&
    enforcementActionForWalkthrough &&
    !isNaN(cvIntForWalkthrough) &&
    cvIntForWalkthrough < 8
  ) {
    const recordedStatus = String(receipt.status ?? "");
    console.log("-".repeat(50));
    console.log("LEGACY RECEIPT NOTE");
    console.log("-".repeat(50));
    console.log();
    console.log(
      "This receipt predates the Sprint 15 integrity fix " +
      "(v1.3 / checks_version 8).",
    );
    console.log();
    console.log(
      `The contradiction — enforcement.action='${enforcementActionForWalkthrough}' ` +
      `with status='${recordedStatus}' — indicates that the ` +
      `interceptor surface reported halt or escalate but the receipt ` +
      `claims full checks passed. This is the defect that SAN-213 ` +
      `fixed at emission time and SAN-214 fixed at verification time.`,
    );
    console.log();
    console.log(
      "Re-generate this receipt with SDK >=1.3 to produce a v1.3 " +
      "receipt with consistent status and enforcement.action.",
    );
    console.log();
  }

  // Governance checks
  const checks = (receipt.checks ?? []) as Record<string, unknown>[];
  if (checks.length > 0) {
    console.log("-".repeat(50));
    console.log("GOVERNANCE CHECKS");
    console.log("-".repeat(50));
    for (const check of checks) {
      const icon = check.passed ? "PASS" : "FAIL";
      console.log(`  [${icon}] ${check.check_id}: ${check.name ?? ""}`);
      if (!check.passed && check.evidence) {
        console.log(`         evidence: ${check.evidence}`);
      }
    }
    console.log();
  }

  console.log("=".repeat(50));
}

export const verifyCommand = new Command("verify")
  .description("Verify receipt integrity, signature, and provenance chain")
  .argument("<file>", "Path to receipt JSON file")
  .option("--public-key <path>", "Ed25519 public key for receipt signature")
  .option("--constitution <path>", "Constitution YAML for chain verification")
  .option("--constitution-public-key <path>", "Ed25519 public key for constitution signature")
  .option(
    "--approver-public-key <path>",
    "Trusted approver Ed25519 public key; repeat for each eligible approver",
    (value: string, previous: string[]) => [...previous, value],
    [] as string[],
  )
  .option(
    "--approval-file <path>",
    "Revision-bound approval sidecar to verify (requires --constitution and --constitution-public-key). " +
      "Exits 0 only for a verified chain: receipt signed under --public-key and bound to the approved revision",
  )
  .option(
    "--strict",
    "Require a receipt signature (fail if unsigned or no key), the full pinned receipt schema " +
      "and exact fingerprint and content digest comparisons",
  )
  .option("--format <format>", "Output format: summary (default) or json", "summary")
  .action(async (file, opts) => {
    await runVerify(file, opts);
  });
