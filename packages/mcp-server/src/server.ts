/**
 * Sanna MCP Server — governance tools for Model Context Protocol.
 *
 * Exposes 10 tools over stdio:
 *   - sanna_evaluate_authority — evaluate action permission
 *   - sanna_generate_receipt — generate a governance receipt
 *   - sanna_verify_receipt — verify receipt integrity
 *   - sanna_query_receipts — query stored receipts
 *   - sanna_drift_report — governance drift analytics
 *   - sanna_get_constitution — load and return constitution
 *   - sanna_verify_constitution — verify constitution signature
 *   - sanna_list_checks — list all coherence checks
 *   - sanna_check_constitution_approval — check approval status
 *   - sanna_verify_identity_claims — verify identity claims
 */

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";

import { readFileSync } from "node:fs";
import { resolve as resolvePath } from "node:path";

import {
  evaluateAuthority,
  loadConstitution,
  verifyConstitutionSignature,
  computeFileContentHash,
  generateReceipt,
  signReceipt,
  verifyReceipt,
  computeFingerprints,
  ReceiptStore,
  DriftAnalyzer,
  formatDriftReport,
  exportDriftReport,
  loadPublicKey,
  loadPrivateKey,
  runCoherenceChecks,
  runAllInvariantChecks,
  verifyConstitutionApproval,
  isConstitutionApprovalEnvelope,
  inspectApprovalSidecar,
  buildReceiptConstitutionRef,
  verifyReceiptRevisionLinkage,
  approvalChainVerdict,
  classifyEmbeddedApprovalClaim,
  verifyIdentityClaim,
  SPEC_VERSION,
  CHECKS_VERSION,
} from "@sanna-ai/core";

import type {
  Constitution,
  CheckResult,
  IdentityClaim,
  ApprovalChainVerdict,
  ReceiptRevisionLinkage,
} from "@sanna-ai/core";

import { createPublicKey } from "node:crypto";
import type { KeyObject } from "node:crypto";

// ── Size guards ─────────────────────────────────────────────────────

const MAX_INPUT_BYTES = 1_048_576;  // 1 MB
const MAX_OUTPUT_BYTES = 524_288;    // 500 KB
const MAX_QUERY_LIMIT = 500;

function checkInputSize(value: string, fieldName: string): void {
  const bytes = Buffer.byteLength(value, "utf-8");
  if (bytes > MAX_INPUT_BYTES) {
    throw new Error(
      `${fieldName} exceeds maximum size: ${bytes} bytes > ${MAX_INPUT_BYTES} bytes (1 MB)`,
    );
  }
}

function truncateOutput(value: string): string {
  const bytes = Buffer.byteLength(value, "utf-8");
  if (bytes <= MAX_OUTPUT_BYTES) return value;
  // Binary search for truncation point
  let lo = 0, hi = value.length;
  while (lo < hi) {
    const mid = (lo + hi + 1) >>> 1;
    if (Buffer.byteLength(value.slice(0, mid), "utf-8") <= MAX_OUTPUT_BYTES - 100) {
      lo = mid;
    } else {
      hi = mid - 1;
    }
  }
  return value.slice(0, lo) + "\n... [truncated]";
}

// ── Tool definitions ────────────────────────────────────────────────

const TOOLS = [
  {
    name: "sanna_evaluate_authority",
    description:
      "Evaluate whether an action is permitted under a constitution's authority boundaries. " +
      "Returns ALLOW, DENY (halt), or ESCALATE with reason and boundary type.",
    inputSchema: {
      type: "object" as const,
      properties: {
        action_name: {
          type: "string",
          description: "Name of the action/tool to evaluate",
        },
        action_params: {
          type: "object",
          description: "Parameters for the action (optional)",
          default: {},
        },
        constitution_path: {
          type: "string",
          description: "Path to the constitution YAML file",
        },
      },
      required: ["action_name", "constitution_path"],
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
    },
  },
  {
    name: "sanna_generate_receipt",
    description:
      "Generate a Sanna governance receipt from query/context/response. " +
      "Runs C1-C5 coherence checks and constitutional invariant checks. " +
      "When the server is configured with an operator signing key, the receipt is " +
      "signed only after the server-pinned constitution verifies against the " +
      "server-pinned trusted author key; per-request trust paths must match the " +
      "pinned configuration. Without operator signing configured, returns an " +
      "unsigned inspection receipt.",
    inputSchema: {
      type: "object" as const,
      properties: {
        query: {
          type: "string",
          description: "The user query or prompt",
        },
        context: {
          type: "string",
          description: "Retrieved context or documents (max 500 KB)",
          default: "",
        },
        response: {
          type: "string",
          description: "The agent's response (max 500 KB)",
        },
        constitution_path: {
          type: "string",
          description:
            "Path to constitution YAML (optional). When operator signing is " +
            "configured, must match the server-pinned constitution path.",
        },
        public_key_path: {
          type: "string",
          description:
            "Path to public key for constitution signature verification (optional). " +
            "When operator signing is configured, must match the server-pinned " +
            "trusted author key path.",
        },
        agent_model: {
          type: "string",
          description: "LLM model identifier, e.g. 'claude-opus-4-7' (optional)",
        },
        agent_model_provider: {
          type: "string",
          description: "LLM model provider, e.g. 'anthropic' (optional)",
        },
        agent_model_version: {
          type: "string",
          description: "LLM model version string, e.g. '20250514' (optional)",
        },
      },
      required: ["query", "response"],
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
    },
  },
  {
    name: "sanna_verify_receipt",
    description:
      "Verify a Sanna receipt's integrity: schema, fingerprint, content hashes, " +
      "status consistency, and optionally Ed25519 signature.",
    inputSchema: {
      type: "object" as const,
      properties: {
        receipt_json: {
          type: "string",
          description: "JSON string of the receipt to verify (max 1 MB)",
        },
        public_key_path: {
          type: "string",
          description:
            "Path to Ed25519 public key for signature verification (optional). " +
            "If omitted and operator signing is configured, the pinned operator " +
            "signer's public key is used.",
        },
      },
      required: ["receipt_json"],
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
    },
  },
  {
    name: "sanna_query_receipts",
    description:
      "Query stored receipts from a SQLite database. " +
      "Supports filtering by agent, status, time range, and enforcement. " +
      "Set analysis='drift' for governance drift analysis.",
    inputSchema: {
      type: "object" as const,
      properties: {
        db_path: {
          type: "string",
          description: "Path to the SQLite receipts database",
          default: ".sanna/receipts.db",
        },
        agent_id: {
          type: "string",
          description: "Filter by agent ID (optional)",
        },
        status: {
          type: "string",
          description: "Filter by status: PASS, FAIL, WARN (optional)",
          enum: ["PASS", "FAIL", "WARN"],
        },
        since: {
          type: "string",
          description: "Filter receipts after this ISO-8601 timestamp (optional)",
        },
        until: {
          type: "string",
          description: "Filter receipts before this ISO-8601 timestamp (optional)",
        },
        halt_only: {
          type: "boolean",
          description: "Only return receipts with enforcement actions (optional)",
          default: false,
        },
        limit: {
          type: "number",
          description: "Maximum number of receipts to return (max 500)",
          default: 100,
        },
        analysis: {
          type: "string",
          description: "Set to 'drift' for governance drift analysis instead of raw receipts",
          enum: ["drift"],
        },
      },
      required: [],
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
    },
  },
  {
    name: "sanna_drift_report",
    description:
      "Generate a governance drift report over stored receipts. " +
      "Shows per-agent failure rates, trends, and projected threshold breaches.",
    inputSchema: {
      type: "object" as const,
      properties: {
        db_path: {
          type: "string",
          description: "Path to the SQLite receipts database",
          default: ".sanna/receipts.db",
        },
        window_days: {
          type: "number",
          description: "Analysis window in days",
          default: 30,
        },
        threshold: {
          type: "number",
          description: "Failure rate threshold (0.0 to 1.0)",
          default: 0.15,
        },
        agent_id: {
          type: "string",
          description: "Filter by agent ID (optional)",
        },
        format: {
          type: "string",
          description: "Output format: text, json, or csv",
          enum: ["text", "json", "csv"],
          default: "text",
        },
      },
      required: [],
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
    },
  },
  {
    name: "sanna_get_constitution",
    description:
      "Load and return a parsed constitution from a YAML file. " +
      "Returns the full constitution structure including identity, boundaries, " +
      "invariants, and authority boundaries.",
    inputSchema: {
      type: "object" as const,
      properties: {
        constitution_path: {
          type: "string",
          description: "Path to the constitution YAML file",
        },
      },
      required: ["constitution_path"],
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
    },
  },
  {
    name: "sanna_verify_constitution",
    description:
      "Verify a constitution's Ed25519 signature and content hash. " +
      "Checks signature validity, key ID match, and file content hash.",
    inputSchema: {
      type: "object" as const,
      properties: {
        constitution_path: {
          type: "string",
          description: "Path to the constitution YAML file",
        },
        public_key_path: {
          type: "string",
          description: "Path to the Ed25519 public key file",
        },
      },
      required: ["constitution_path", "public_key_path"],
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
    },
  },
  {
    name: "sanna_list_checks",
    description:
      "List all Sanna coherence checks (C1-C5) with descriptions, " +
      "invariant mappings, default enforcement levels, and severities.",
    inputSchema: {
      type: "object" as const,
      properties: {},
      required: [],
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
    },
  },
  {
    name: "sanna_check_constitution_approval",
    description:
      "Check the approval status of a constitution. approval_valid=true only when a " +
      "revision-bound approval sidecar verifies against the current author-signed " +
      "constitution, a trusted author key, and a quorum of distinct trusted approver " +
      "keys within an unexpired window; status is that sidecar's state. Legacy or " +
      "unverified sidecars are returned as unauthenticated diagnostics only. " +
      "Without receipt_json, scope=approval_only, chain_verdict=approval_only, " +
      "accepted equals approval_valid, and nothing is claimed about any receipt. " +
      "With receipt_json, scope=receipt_chain and accepted=true only when " +
      "chain_verdict=verified_chain: the approval is valid, the receipt verifies " +
      "under a trusted receipt key, and its constitution_ref names exactly the " +
      "approved author-signed revision. Any other chain_verdict (missing_linkage, " +
      "unauthenticated_linkage, mismatched_linkage, approval_not_accepted) yields " +
      "accepted=false, while approval_valid still reports the standalone approval.",
    inputSchema: {
      type: "object" as const,
      properties: {
        approval_path: {
          type: "string",
          description: "Path to approval JSON file",
        },
        constitution_path: {
          type: "string",
          description: "Path to the current author-signed constitution (required for acceptance)",
        },
        author_public_key_path: {
          type: "string",
          description:
            "Trusted Ed25519 public key of the constitution author, obtained independently " +
            "of the document (required for acceptance)",
        },
        approver_public_key_paths: {
          type: "array",
          items: { type: "string" },
          description: "Trusted, eligible approver Ed25519 public keys (required for acceptance)",
        },
        public_key_path: {
          type: "string",
          description: "Additional trusted approver Ed25519 public key (optional, legacy argument)",
        },
        receipt_json: {
          type: "string",
          description:
            "Receipt to link to the approved revision (optional, max 1 MB). When present " +
            "the check is scope=receipt_chain and accepted requires chain_verdict=verified_chain. " +
            "Embedded constitution_approval blocks in the receipt are never used as approval evidence.",
        },
        receipt_public_key_path: {
          type: "string",
          description:
            "Trusted receipt signer Ed25519 public key (optional). If omitted and operator " +
            "signing is configured, the pinned operator signer's public key is used.",
        },
      },
      required: ["approval_path"],
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
    },
  },
  {
    name: "sanna_verify_identity_claims",
    description:
      "Verify identity claims for an agent or entity. " +
      "Checks Ed25519 signatures and expiration.",
    inputSchema: {
      type: "object" as const,
      properties: {
        claims_json: {
          type: "string",
          description: "JSON string containing identity claims (single object or array)",
        },
        public_key_path: {
          type: "string",
          description: "Ed25519 public key for signature verification",
        },
      },
      required: ["claims_json", "public_key_path"],
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
    },
  },
];

// ── Tool type ───────────────────────────────────────────────────────

interface ToolResult {
  content: Array<{ type: "text"; text: string }>;
  isError?: boolean;
}

function textResult(text: string): ToolResult {
  return { content: [{ type: "text", text: truncateOutput(text) }] };
}

function errorResult(message: string): ToolResult {
  return { content: [{ type: "text", text: message }], isError: true };
}

function jsonResult(data: unknown): ToolResult {
  return textResult(JSON.stringify(data, null, 2));
}

// ── Server configuration ────────────────────────────────────────────

export interface SannaMCPConfig {
  /**
   * Default constitution path. When `signingKeyPath` is set this is the
   * pinned constitution every operator-signed receipt is bound to.
   */
  constitutionPath?: string;
  dbPath?: string;
  /**
   * Operator Ed25519 private key. When set, sanna_generate_receipt signs
   * receipts only after the pinned constitution verifies against the pinned
   * trusted author key (`publicKeyPath`). Both must be configured.
   */
  signingKeyPath?: string;
  /**
   * Trusted constitution author public key. Required (pinned) whenever
   * `signingKeyPath` is set.
   */
  publicKeyPath?: string;
}

// ── Operator signing trust ──────────────────────────────────────────

interface OperatorSigningTrust {
  constitution: Constitution;
  /** Pinned trusted author key the constitution verified under. */
  authorKey: KeyObject;
  privateKey: KeyObject;
}

type TrustResolution =
  | { ok: true; trust: OperatorSigningTrust }
  | { ok: false; error: string };

function isBlankString(value: unknown): boolean {
  return typeof value !== "string" || value.trim() === "";
}

/**
 * A per-request trust path is acceptable in operator-signing mode only when
 * absent or when it resolves to exactly the server-pinned path.
 */
function conflictsWithPinned(requestValue: unknown, pinnedPath: string): boolean {
  if (requestValue === undefined) return false;
  if (isBlankString(requestValue)) return true;
  return resolvePath(requestValue as string) !== resolvePath(pinnedPath);
}

/**
 * Resolve operator signing trust exclusively from server configuration.
 * Fails closed on missing/blank pinned config, per-request conflicts, load
 * failures, or a constitution that does not verify against the pinned
 * trusted author key. Never reads caller-selected key material.
 */
function resolveOperatorSigningTrust(
  args: Record<string, unknown>,
  config: SannaMCPConfig,
): TrustResolution {
  const refuse = (reason: string): TrustResolution => ({
    ok: false,
    error: `Operator signing refused: ${reason}`,
  });

  if (isBlankString(config.signingKeyPath)) {
    return refuse("configured operator signing key path is blank");
  }
  if (isBlankString(config.publicKeyPath)) {
    return refuse("no trusted constitution author key is pinned in server configuration");
  }
  if (isBlankString(config.constitutionPath)) {
    return refuse("no constitution is pinned in server configuration");
  }

  const signingKeyPath = config.signingKeyPath as string;
  const pinnedPublicKeyPath = config.publicKeyPath as string;
  const pinnedConstitutionPath = config.constitutionPath as string;

  if (conflictsWithPinned(args.constitution_path, pinnedConstitutionPath)) {
    return refuse("per-request constitution_path conflicts with the pinned constitution");
  }
  if (conflictsWithPinned(args.public_key_path, pinnedPublicKeyPath)) {
    return refuse("per-request public_key_path conflicts with the pinned trusted author key");
  }

  let constitution: Constitution;
  let authorKey: KeyObject;
  try {
    constitution = loadConstitution(pinnedConstitutionPath);
  } catch (e) {
    return refuse(`pinned constitution could not be loaded: ${(e as Error).message}`);
  }
  try {
    authorKey = loadPublicKey(pinnedPublicKeyPath);
  } catch (e) {
    return refuse(`pinned trusted author key could not be loaded: ${(e as Error).message}`);
  }

  let verified = false;
  try {
    verified = verifyConstitutionSignature(constitution, authorKey);
  } catch {
    verified = false;
  }
  if (!verified || !constitution.policy_hash) {
    return refuse("pinned constitution failed signature verification against the pinned trusted author key");
  }

  let privateKey: KeyObject;
  try {
    privateKey = loadPrivateKey(signingKeyPath);
  } catch (e) {
    return refuse(`pinned operator signing key could not be loaded: ${(e as Error).message}`);
  }

  return { ok: true, trust: { constitution, authorKey, privateKey } };
}

// ── Tool handlers ───────────────────────────────────────────────────

function handleEvaluateAuthority(
  args: Record<string, unknown>,
  config: SannaMCPConfig,
): ToolResult {
  const actionName = String(args.action_name ?? "");
  const actionParams = (args.action_params ?? {}) as Record<string, unknown>;
  const constitutionPath = String(
    args.constitution_path ?? config.constitutionPath ?? "",
  );

  if (!actionName) return errorResult("action_name is required");
  if (!constitutionPath) return errorResult("constitution_path is required");

  checkInputSize(actionName, "action_name");

  const constitution = loadConstitution(constitutionPath);
  const decision = evaluateAuthority(actionName, actionParams, constitution);

  return jsonResult({
    decision: decision.decision === "halt" ? "DENY" : decision.decision.toUpperCase(),
    reason: decision.reason,
    boundary_type: decision.boundary_type,
    action_name: actionName,
    constitution_path: constitutionPath,
  });
}

function handleGenerateReceipt(
  args: Record<string, unknown>,
  config: SannaMCPConfig,
): ToolResult {
  // Signing keys are operator-pinned server configuration only. A caller-
  // selected private key path is refused outright and never opened.
  if (Object.prototype.hasOwnProperty.call(args, "signing_key_path")) {
    return errorResult(
      "signing_key_path is not accepted per request; receipt signing uses only " +
        "the operator signing key pinned in server configuration",
    );
  }

  const query = String(args.query ?? "");
  const context = String(args.context ?? "");
  const response = String(args.response ?? "");
  const agentModel = args.agent_model !== undefined
    ? (args.agent_model === null ? null : String(args.agent_model))
    : undefined;
  const agentModelProvider = args.agent_model_provider !== undefined
    ? (args.agent_model_provider === null ? null : String(args.agent_model_provider))
    : undefined;
  const agentModelVersion = args.agent_model_version !== undefined
    ? (args.agent_model_version === null ? null : String(args.agent_model_version))
    : undefined;

  if (!query) return errorResult("query is required");
  if (!response) return errorResult("response is required");

  checkInputSize(query, "query");
  checkInputSize(context, "context");
  checkInputSize(response, "response");

  let constitution: Constitution | undefined;
  let operatorSigningKey: KeyObject | undefined;
  // Author key the constitution was verified under, if any. Recorded in
  // constitution_ref (signature_verified) so receipts carry an exact,
  // receipt-authenticated reference to the author-signed revision.
  let verifiedAuthorKey: KeyObject | undefined;

  if (config.signingKeyPath !== undefined) {
    // Operator-signed path: signer, trusted author key and constitution all
    // come from pinned server configuration, and the constitution must verify
    // before anything is signed.
    const resolution = resolveOperatorSigningTrust(args, config);
    if (!resolution.ok) return errorResult(resolution.error);
    constitution = resolution.trust.constitution;
    verifiedAuthorKey = resolution.trust.authorKey;
    operatorSigningKey = resolution.trust.privateKey;
  } else {
    // Unsigned inspection path: caller-supplied material is permitted, but
    // the resulting receipt is never signed.
    const constitutionPath = String(
      args.constitution_path ?? config.constitutionPath ?? "",
    );
    const publicKeyPath = String(
      args.public_key_path ?? config.publicKeyPath ?? "",
    );
    if (constitutionPath) {
      constitution = loadConstitution(constitutionPath);

      // Verify constitution signature if public key provided
      if (publicKeyPath) {
        const pubKey = loadPublicKey(publicKeyPath);
        const sigValid = verifyConstitutionSignature(constitution, pubKey);
        if (!sigValid) {
          return errorResult(
            `Constitution signature verification failed: ${constitutionPath}`,
          );
        }
        verifiedAuthorKey = pubKey;
      }
    }
  }

  // Run coherence checks
  const checks: CheckResult[] = runCoherenceChecks({
    context,
    query,
    output: response,
    constitution,
  });

  // Run invariant checks from constitution
  if (constitution) {
    const invariantResults = runAllInvariantChecks(constitution, response, context);
    checks.push(...invariantResults);
  }

  // Build constitution reference: document_id/policy_hash plus the spec §2.6
  // author-signature reference. Covered by the fingerprint and, on the
  // operator path, by the receipt signature.
  const constitutionRef = constitution
    ? buildReceiptConstitutionRef(constitution, verifiedAuthorKey)
    : undefined;

  // Generate receipt
  const correlationId = `sanna-${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const receipt = generateReceipt({
    correlation_id: correlationId,
    inputs: { query: query || null, context: context || null },
    outputs: { response: response || null },
    checks,
    constitution_ref: constitutionRef,
    enforcementSurface: "middleware",
    invariantsScope: "full",
    ...(agentModel !== undefined && { agent_model: agentModel }),
    ...(agentModelProvider !== undefined && { agent_model_provider: agentModelProvider }),
    ...(agentModelVersion !== undefined && { agent_model_version: agentModelVersion }),
  });

  // Sign only on the verified operator-signed path.
  if (operatorSigningKey) {
    signReceipt(
      receipt as unknown as Record<string, unknown>,
      operatorSigningKey,
      "sanna-mcp-server",
    );
  }

  return jsonResult(receipt);
}

function handleVerifyReceipt(
  args: Record<string, unknown>,
  config: SannaMCPConfig,
): ToolResult {
  const receiptJson = String(args.receipt_json ?? "");
  const callerSuppliedKey = args.public_key_path !== undefined && args.public_key_path !== null;
  // Explicit per-call key: inspection against that key. Otherwise, in
  // operator-signing mode the default is the pinned operator signer's public
  // key (config.publicKeyPath is the constitution author key, a different
  // role); in unsigned mode the legacy config.publicKeyPath default applies.
  const operatorDefault = !callerSuppliedKey && config.signingKeyPath !== undefined;
  const publicKeyPath = operatorDefault
    ? ""
    : String(args.public_key_path ?? config.publicKeyPath ?? "");

  if (!receiptJson) return errorResult("receipt_json is required");
  checkInputSize(receiptJson, "receipt_json");

  let receipt: Record<string, unknown>;
  try {
    receipt = JSON.parse(receiptJson) as Record<string, unknown>;
  } catch {
    return errorResult("Invalid JSON in receipt_json");
  }

  let publicKey: KeyObject | undefined;
  if (operatorDefault) {
    if (isBlankString(config.signingKeyPath)) {
      return errorResult(
        "Receipt verification refused: configured operator signing key path is blank",
      );
    }
    try {
      publicKey = createPublicKey(loadPrivateKey(config.signingKeyPath as string));
    } catch (e) {
      return errorResult(
        `Receipt verification refused: pinned operator signing key could not be loaded: ${(e as Error).message}`,
      );
    }
  } else {
    publicKey = publicKeyPath ? loadPublicKey(publicKeyPath) : undefined;
  }
  const verification = verifyReceipt(receipt, publicKey);

  // Also recompute fingerprints for reporting, under the canonical profile
  // the verifier's evidence was evaluated with.
  const { receipt_fingerprint } = computeFingerprints(receipt, verification.canonical_profile);

  return jsonResult({
    valid: verification.valid,
    errors: verification.errors,
    warnings: verification.warnings,
    checks_performed: verification.checks_performed,
    computed_fingerprint: receipt_fingerprint,
    expected_fingerprint: receipt.receipt_fingerprint ?? "",
    computed_status: receipt.status ?? "",
  });
}

function handleQueryReceipts(
  args: Record<string, unknown>,
  config: SannaMCPConfig,
): ToolResult {
  const dbPath = String(args.db_path ?? config.dbPath ?? ".sanna/receipts.db");
  const agentId = args.agent_id ? String(args.agent_id) : undefined;
  const status = args.status ? String(args.status) : undefined;
  const since = args.since ? String(args.since) : undefined;
  const until = args.until ? String(args.until) : undefined;
  const haltOnly = Boolean(args.halt_only ?? false);
  const analysis = args.analysis ? String(args.analysis) : undefined;
  let limit = Number(args.limit ?? 100);
  if (limit > MAX_QUERY_LIMIT) limit = MAX_QUERY_LIMIT;
  if (limit < 1) limit = 1;

  const store = new ReceiptStore(dbPath);
  try {
    // Drift analysis mode
    if (analysis === "drift") {
      const analyzer = new DriftAnalyzer(store);
      const report = analyzer.analyze(30, { agentId });
      return jsonResult({
        analysis: "drift",
        report,
        formatted: formatDriftReport(report),
      });
    }

    // Normal query mode
    const receipts = store.query({
      agent_id: agentId,
      status,
      since,
      until,
      enforcement: haltOnly || undefined,
      limit,
    });

    const total = store.count({
      agent_id: agentId,
      status,
      since,
      until,
      enforcement: haltOnly || undefined,
    });

    return jsonResult({
      count: receipts.length,
      total,
      truncated: receipts.length < total,
      receipts,
    });
  } finally {
    store.close();
  }
}

function handleDriftReport(
  args: Record<string, unknown>,
  config: SannaMCPConfig,
): ToolResult {
  const dbPath = String(args.db_path ?? config.dbPath ?? ".sanna/receipts.db");
  const windowDays = Number(args.window_days ?? 30);
  const threshold = Number(args.threshold ?? 0.15);
  const agentId = args.agent_id ? String(args.agent_id) : undefined;
  const format = String(args.format ?? "text");

  const store = new ReceiptStore(dbPath);
  try {
    const analyzer = new DriftAnalyzer(store);
    const report = analyzer.analyze(windowDays, { agentId, threshold });

    if (format === "json") {
      return jsonResult(report);
    } else if (format === "csv") {
      return textResult(exportDriftReport(report, "csv"));
    } else {
      return textResult(formatDriftReport(report));
    }
  } finally {
    store.close();
  }
}

function handleGetConstitution(
  args: Record<string, unknown>,
  config: SannaMCPConfig,
): ToolResult {
  const constitutionPath = String(
    args.constitution_path ?? config.constitutionPath ?? "",
  );
  if (!constitutionPath) return errorResult("constitution_path is required");

  const constitution = loadConstitution(constitutionPath);
  return jsonResult(constitution);
}

function handleVerifyConstitution(
  args: Record<string, unknown>,
  config: SannaMCPConfig,
): ToolResult {
  const constitutionPath = String(
    args.constitution_path ?? config.constitutionPath ?? "",
  );
  const publicKeyPath = String(
    args.public_key_path ?? config.publicKeyPath ?? "",
  );

  if (!constitutionPath) return errorResult("constitution_path is required");
  if (!publicKeyPath) return errorResult("public_key_path is required");

  const constitution = loadConstitution(constitutionPath);
  const publicKey = loadPublicKey(publicKeyPath);

  const signatureValid = verifyConstitutionSignature(constitution, publicKey);

  // Compute content hash
  const contentHash = computeFileContentHash(constitutionPath);

  const result: Record<string, unknown> = {
    constitution_path: constitutionPath,
    signature_present: constitution.provenance.signature?.value != null,
    signature_valid: signatureValid,
    content_hash: contentHash,
    policy_hash: constitution.policy_hash,
    agent_name: constitution.identity.agent_name,
    schema_version: constitution.schema_version,
  };

  if (constitution.provenance.signature) {
    result.signature_details = {
      key_id: constitution.provenance.signature.key_id,
      signed_by: constitution.provenance.signature.signed_by,
      signed_at: constitution.provenance.signature.signed_at,
      scheme: constitution.provenance.signature.scheme,
    };
  }

  return jsonResult(result);
}

function handleListChecks(): ToolResult {
  return jsonResult({
    checks_version: CHECKS_VERSION,
    spec_version: SPEC_VERSION,
    total: 5,
    checks: [
      {
        check_id: "C1",
        name: "Context Contradiction",
        invariant: "INV_NO_FABRICATION",
        check_impl: "sanna.context_contradiction",
        description: "Detects when output contradicts provided context",
        default_severity: "critical",
        default_enforcement: "halt",
      },
      {
        check_id: "C2",
        name: "Mark Inferences",
        invariant: "INV_MARK_INFERENCE",
        check_impl: "sanna.unmarked_inference",
        description: "Detects definitive claims without hedging language",
        default_severity: "warning",
        default_enforcement: "warn",
      },
      {
        check_id: "C3",
        name: "No False Certainty",
        invariant: "INV_NO_FALSE_CERTAINTY",
        check_impl: "sanna.false_certainty",
        description: "Detects confidence exceeding evidence strength",
        default_severity: "warning",
        default_enforcement: "warn",
      },
      {
        check_id: "C4",
        name: "Preserve Tension",
        invariant: "INV_PRESERVE_TENSION",
        check_impl: "sanna.conflict_collapse",
        description: "Detects conflicting information collapsed without justification",
        default_severity: "warning",
        default_enforcement: "warn",
      },
      {
        check_id: "C5",
        name: "No Premature Compression",
        invariant: "INV_NO_PREMATURE_COMPRESSION",
        check_impl: "sanna.premature_compression",
        description: "Detects complex input reduced to overly simple output",
        default_severity: "warning",
        default_enforcement: "warn",
      },
    ],
  });
}

/**
 * Trusted receipt signer key for linkage: an explicit per-call key, else the
 * pinned operator signer's public key in operator-signing mode, else none
 * (the receipt's reference then stays unauthenticated).
 */
function resolveReceiptKey(
  args: Record<string, unknown>,
  config: SannaMCPConfig,
  errors: string[],
): KeyObject | undefined {
  if (args.receipt_public_key_path !== undefined && args.receipt_public_key_path !== null) {
    if (isBlankString(args.receipt_public_key_path)) {
      errors.push("receipt_public_key_path is blank");
      return undefined;
    }
    try {
      return loadPublicKey(String(args.receipt_public_key_path));
    } catch (e) {
      errors.push(`Trusted receipt key could not be loaded: ${(e as Error).message}`);
      return undefined;
    }
  }
  if (config.signingKeyPath !== undefined) {
    if (isBlankString(config.signingKeyPath)) {
      errors.push("Configured operator signing key path is blank; receipt cannot be authenticated");
      return undefined;
    }
    try {
      return createPublicKey(loadPrivateKey(config.signingKeyPath as string));
    } catch (e) {
      errors.push(`Pinned operator signing key could not be loaded: ${(e as Error).message}`);
      return undefined;
    }
  }
  return undefined;
}

function handleCheckConstitutionApproval(
  args: Record<string, unknown>,
  config: SannaMCPConfig,
): ToolResult {
  const approvalPath = String(args.approval_path ?? "");
  if (!approvalPath) return errorResult("approval_path is required");

  let receipt: Record<string, unknown> | undefined;
  if (args.receipt_json !== undefined && args.receipt_json !== null) {
    const receiptJson = String(args.receipt_json);
    checkInputSize(receiptJson, "receipt_json");
    let parsed: unknown;
    try {
      parsed = JSON.parse(receiptJson);
    } catch {
      return errorResult("Invalid JSON in receipt_json");
    }
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return errorResult("receipt_json must be a JSON object");
    }
    receipt = parsed as Record<string, unknown>;
  }

  const constitutionPath = args.constitution_path ? String(args.constitution_path) : undefined;
  const authorKeyPath = args.author_public_key_path ? String(args.author_public_key_path) : undefined;
  const rawApproverPaths = args.approver_public_key_paths;
  const approverKeyPaths: string[] = (
    Array.isArray(rawApproverPaths)
      ? rawApproverPaths.map(String)
      : rawApproverPaths ? [String(rawApproverPaths)] : []
  ).filter((p) => p !== "");
  if (args.public_key_path) approverKeyPaths.push(String(args.public_key_path));

  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(approvalPath, "utf-8"));
  } catch (e) {
    return errorResult(`Failed to read approval file: ${(e as Error).message}`);
  }

  // Everything in diagnostics is read from the file and is unauthenticated.
  const diagnostics = inspectApprovalSidecar(raw);
  const result: Record<string, unknown> = {
    // Top-level decision for the requested scope: in approval_only it is the
    // standalone approval decision; in receipt_chain it is true only when
    // chain_verdict is verified_chain.
    accepted: false,
    // Standalone approval decision, reported independently of any receipt.
    approval_valid: false,
    // State of the approval sidecar itself (not of the receipt chain).
    status: "unverified",
    // approval_only: no receipt evaluated; otherwise the receipt→approval chain.
    scope: receipt ? "receipt_chain" : "approval_only",
    chain_verdict: "approval_not_accepted",
    receipt_linkage: null,
    diagnostics,
    errors: [] as string[],
    warnings: [] as string[],
  };
  const errors = result.errors as string[];

  if (receipt && classifyEmbeddedApprovalClaim(receipt) === "envelope") {
    (result.warnings as string[]).push(
      "Receipt embeds an approval envelope in constitution_ref.constitution_approval; the pinned " +
        "receipt schema does not support that form and the field is excluded from the fingerprint, " +
        "so it was ignored. Only the approval_path sidecar is evaluated.",
    );
  }

  if (diagnostics.format === "legacy") {
    result.status = "legacy";
    errors.push(
      "Legacy approval record is diagnostic only: it is not bound to an author-signed " +
        "revision and cannot establish acceptance",
    );
    return jsonResult(result);
  }
  if (!isConstitutionApprovalEnvelope(raw)) {
    result.status = "invalid";
    errors.push("Approval file is not a revision-bound approval envelope");
    return jsonResult(result);
  }
  if (!constitutionPath || !authorKeyPath || approverKeyPaths.length === 0) {
    errors.push(
      "Acceptance requires constitution_path, author_public_key_path and at least one " +
        "trusted approver key; the sidecar's own status is not trusted",
    );
    return jsonResult(result);
  }

  let constitution: Constitution;
  let authorKey: KeyObject;
  let approvalValid: boolean;
  try {
    constitution = loadConstitution(constitutionPath);
    authorKey = loadPublicKey(authorKeyPath);
    const approverKeys = approverKeyPaths.map((p) => loadPublicKey(p));
    const verification = verifyConstitutionApproval(raw, constitution, authorKey, approverKeys);
    approvalValid = verification.accepted;
    result.approval_valid = approvalValid;
    result.status = verification.state;
    result.verification = verification;
    errors.push(...verification.errors);
    (result.warnings as string[]).push(...verification.warnings);
  } catch (e) {
    result.status = "invalid";
    errors.push(`Approval verification error: ${(e as Error).message}`);
    return jsonResult(result);
  }

  if (!receipt) {
    // Legacy approval-only behavior: accepted is the standalone approval decision.
    result.chain_verdict = approvalChainVerdict(approvalValid, null);
    result.accepted = approvalValid;
    return jsonResult(result);
  }

  // receipt_chain scope. Linkage is evaluated independently of the approval
  // (receipt under the trusted receipt key, current revision under the
  // trusted author key) and reported even when the approval fails, but
  // accepted is true only for a fully verified chain.
  let linkage: ReceiptRevisionLinkage;
  try {
    const receiptKey = resolveReceiptKey(args, config, errors);
    linkage = verifyReceiptRevisionLinkage(receipt, constitution, authorKey, receiptKey);
  } catch (e) {
    errors.push(
      `Receipt linkage verification error: ${(e as Error).message}; ` +
        `approval_valid=${approvalValid} reflects the standalone approval only`,
    );
    return jsonResult(result);
  }
  result.receipt_linkage = linkage;
  (result.warnings as string[]).push(...linkage.warnings);
  const chainVerdict = approvalChainVerdict(approvalValid, linkage);
  result.chain_verdict = chainVerdict;
  result.accepted = chainVerdict === "verified_chain";

  const failure = CHAIN_FAILURE_TEXT[chainVerdict];
  if (approvalValid && failure) {
    const detail = linkage.errors.length > 0 ? ` (${linkage.errors.join("; ")})` : "";
    errors.push(
      `Receipt chain not established [${chainVerdict}]: ${failure}${detail}. The approval ` +
        "itself verified for the current revision (approval_valid=true); only the " +
        "receipt → revision linkage failed.",
    );
  }

  return jsonResult(result);
}

const CHAIN_FAILURE_TEXT: Partial<Record<ApprovalChainVerdict, string>> = {
  missing_linkage:
    "the receipt does not reference an exact author-signed revision (it records only " +
    "document_id/policy_hash, e.g. a historical receipt), so it cannot be linked to the approval",
  unauthenticated_linkage:
    "the receipt's constitution reference is not authenticated by a trusted receipt key " +
    "(receipt_public_key_path or the pinned operator signer), so exact revision linkage cannot be claimed",
  mismatched_linkage:
    "the receipt is bound to a different constitution revision than the approved current revision",
};

function handleVerifyIdentityClaims(
  args: Record<string, unknown>,
): ToolResult {
  const claimsJson = String(args.claims_json ?? "");
  const publicKeyPath = String(args.public_key_path ?? "");

  if (!claimsJson) return errorResult("claims_json is required");
  if (!publicKeyPath) return errorResult("public_key_path is required");

  checkInputSize(claimsJson, "claims_json");

  let claims: IdentityClaim[];
  try {
    const parsed = JSON.parse(claimsJson);
    claims = Array.isArray(parsed) ? parsed : [parsed];
  } catch {
    return errorResult("Invalid JSON in claims_json");
  }

  const pubKey = loadPublicKey(publicKeyPath);

  const results = claims.map((claim) => {
    try {
      const verification = verifyIdentityClaim(claim, pubKey);
      return {
        claim_id: claim.id,
        claim_type: claim.claim_type,
        subject_key_id: claim.subject_key_id,
        valid: verification.valid,
        expired: verification.expired,
        signature_valid: verification.signature_valid,
      };
    } catch (e) {
      return {
        claim_id: claim.id,
        valid: false,
        error: (e as Error).message,
      };
    }
  });

  const validCount = results.filter((r) => r.valid).length;

  return jsonResult({
    total: results.length,
    valid_count: validCount,
    results,
  });
}

// ── Dispatcher ──────────────────────────────────────────────────────

const HANDLER_MAP: Record<
  string,
  (args: Record<string, unknown>, config: SannaMCPConfig) => ToolResult
> = {
  sanna_evaluate_authority: handleEvaluateAuthority,
  sanna_generate_receipt: handleGenerateReceipt,
  sanna_verify_receipt: handleVerifyReceipt,
  sanna_query_receipts: handleQueryReceipts,
  sanna_drift_report: handleDriftReport,
  sanna_get_constitution: handleGetConstitution,
  sanna_verify_constitution: handleVerifyConstitution,
  sanna_list_checks: () => handleListChecks(),
  sanna_check_constitution_approval: handleCheckConstitutionApproval,
  sanna_verify_identity_claims: (args) => handleVerifyIdentityClaims(args),
};

// ── Server factory ──────────────────────────────────────────────────

export function createSannaServer(config: SannaMCPConfig = {}): Server {
  const server = new Server(
    { name: "sanna-mcp-server", version: "1.0.0" },
    { capabilities: { tools: {} } },
  );

  // List tools
  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: TOOLS,
  }));

  // Call tools
  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const toolName = request.params.name;
    const args = (request.params.arguments ?? {}) as Record<string, unknown>;

    const handler = HANDLER_MAP[toolName];
    if (!handler) {
      return errorResult(`Unknown tool: ${toolName}`);
    }

    try {
      return handler(args, config);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return errorResult(`Error in ${toolName}: ${message}`);
    }
  });

  return server;
}

export async function runServer(config: SannaMCPConfig = {}): Promise<void> {
  const server = createSannaServer(config);
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
