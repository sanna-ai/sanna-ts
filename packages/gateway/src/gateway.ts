/**
 * Sanna Gateway — Core Enforcement Proxy
 *
 * MCP server that sits between a client and one or more downstream
 * MCP servers, enforcing constitutional governance with zero code
 * changes to existing agents.
 */

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import {
  ListToolsRequestSchema,
  CallToolRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import crypto, { type KeyObject } from "node:crypto";

import {
  loadConstitution,
  ConstitutionApprovalError,
  computeConstitutionRevision,
  buildReceiptConstitutionRef,
  computeConstitutionHash,
  evaluateAuthority,
  generateReceipt,
  signReceipt,
  checkC2ConstitutionalAlignment,
  checkC4OutputConsistency,
  checkC5ConstraintSatisfaction,
  loadPrivateKey,
  loadPublicKey,
  ReceiptStore,
  LocalSQLiteSink,
  generateManifest,
  redactAttemptedField,
} from "@sanna-ai/core";
import type {
  Constitution,
  Receipt,
  AuthorityDecision,
  CheckResult,
  ReceiptSink,
  ContentMode,
  ConstitutionRevision,
} from "@sanna-ai/core";

import type { GatewayConfig, DownstreamConfig, CallReceiptPrivacy } from "./config.js";
import {
  resolveToolPolicy,
  resolveReceiptPrivacySettings,
  GatewayConfigError,
} from "./config.js";
import { DownstreamConnection } from "./downstream.js";
import type { ToolInfo, ToolCallResult } from "./downstream.js";
import { EscalationStore } from "./escalation.js";
import {
  CircuitBreaker,
  CircuitBreakerOpenError,
} from "./circuit-breaker.js";
import {
  parseNamespacedTool,
  namespaceToolList,
} from "./tool-namespace.js";
import { injectJustificationParam } from "./schema-mutation.js";
import { extractJustification } from "./schema-mutation.js";
import { deliverTokenViaWebhook } from "./webhook.js";
import { deliverTokenToFile } from "./file-delivery.js";
import {
  computeInputHash,
  computeReasoningHash,
  buildReceiptTriad,
} from "./receipt-v2.js";
import type { ReceiptTriad } from "./receipt-v2.js";
import {
  buildGatewayReceiptContent,
  hashesOnlyContentOmission,
} from "./receipt-redaction.js";

// ── Meta-tool names ──────────────────────────────────────────────────

const META_TOOL_APPROVE = "sanna_approve_escalation";
const META_TOOL_DENY = "sanna_deny_escalation";
const META_TOOLS = new Set([META_TOOL_APPROVE, META_TOOL_DENY]);

// ── Types ────────────────────────────────────────────────────────────

interface DownstreamEntry {
  config: DownstreamConfig;
  connection: DownstreamConnection;
  tools: ToolInfo[];
  circuitBreaker: CircuitBreaker;
}

// Helpers

// Config DSL -> receipt schema enforcement_mode enum (SAN-405).
// Spec schema requires {halt, warn, log}; config DSL uses
// {enforced, advisory, permissive}. The anomaly path at gateway.ts (~996)
// hardcodes "halt"; the non-anomaly path uses this helper. Fails loud on
// unsupported config rather than emitting an invalid value.
function configModeToEnforcementLevel(
    mode: "enforced" | "advisory" | "permissive",
): "halt" | "warn" | "log" {
    const map: Record<string, "halt" | "warn" | "log"> = {
        enforced: "halt",
        advisory: "warn",
        permissive: "log",
    };
    const result = map[mode];
    if (!result) {
        throw new Error(
            `Invalid enforcement.mode: '${mode}'. ` +
            `Expected one of: enforced, advisory, permissive.`,
        );
    }
    return result;
}

/**
 * The downstream output text suitable for the output checks: a successful result made
 * only of text blocks with non-blank text. Anything else (error results,
 * non-text content, empty output) returns null and is not content-checked.
 */
function observedOutputText(result: ToolCallResult | null): string | null {
  if (!result || result.isError || result.content.length === 0) return null;
  if (!result.content.every((c) => c.type === "text" && typeof c.text === "string")) {
    return null;
  }
  const text = result.content.map((c) => c.text as string).join("\n");
  return text.trim() ? text : null;
}

// ── SannaGateway ─────────────────────────────────────────────────────

export class SannaGateway {
  private _config: GatewayConfig;
  private _server: Server;
  private _downstreams = new Map<string, DownstreamEntry>();
  private _constitution!: Constitution;
  private _signingKey: KeyObject | null = null;
  private _publicKey: KeyObject | null = null;
  // constitution_ref for every gateway-generated receipt, built once in
  // start(). See _buildConstitutionRef.
  private _constitutionRef: Record<string, unknown> | null = null;
  private _receiptStore: ReceiptStore | null = null;
  private _receiptSink: ReceiptSink | null = null;
  private _escalationStore: EscalationStore | null = null;
  private _contentMode: ContentMode = null;
  // Effective call-receipt privacy (receipts.content_mode + redaction.*),
  // resolved once at start(); see resolveCallReceiptPrivacy.
  private _callPrivacy: CallReceiptPrivacy = { kind: "raw", contentMode: null };
  private _workflowId: string | null = null;
  private _agentSessionId: string = "";
  private _escalationReceiptFingerprints = new Map<string, string>();
  private _manifestEmitted = false;
  private _manifestFailed = false;
  private _manifestEmitPromise: Promise<boolean> | null = null; // SAN-380
  private _manifestFullFingerprint: string | null = null;
  private _suppressedToolNames: Set<string> = new Set();
  // SAN-828: one-time warning when a config still lists "inline" as an
  // escalation token delivery method (it is unsupported — returning the
  // token in the agent-visible response allows self-approval).
  private _inlineDeliveryWarned = false;
  private _allTools: Array<{
    name: string;
    description?: string;
    inputSchema: Record<string, unknown>;
    downstream: string;
    originalName: string;
  }> = [];

  constructor(config: GatewayConfig, receiptSink?: ReceiptSink) {
    // Fail closed on invalid receipt privacy settings before anything else is
    // built (programmatic configs bypass loadGatewayConfig). Re-checked at the
    // top of start() in case the caller mutated the config in between.
    resolveReceiptPrivacySettings(config);
    this._config = config;
    this._receiptSink = receiptSink ?? null;
    this._server = new Server(
      { name: "sanna-gateway", version: "1.0.0" },
      { capabilities: { tools: {} } },
    );
  }

  /**
   * Initialize all components and start the MCP server.
   */
  async start(): Promise<void> {
    // 0. Receipt privacy (receipts.content_mode + redaction.*): validated
    // exactly as requested and resolved BEFORE any sink/store is constructed
    // or any downstream is connected. Throws GatewayConfigError on unknown or
    // non-string modes/fields, non-boolean redaction.enabled, or a
    // contradictory content_mode / redaction combination.
    const privacy = resolveReceiptPrivacySettings(this._config);
    this._contentMode = privacy.contentMode;
    this._callPrivacy = privacy.call;

    // 1. Load constitution
    this._constitution = loadConstitution(this._config.constitution.path);

    // 2. Keys: rebuilt on every start so no trust or signing config carries
    // over from a previous one. A configured author key that cannot be loaded
    // is a config error in every mode (never treated as "no key configured").
    const { signing_key_path, public_key_path } = this._config.constitution;
    this._signingKey = null;
    this._publicKey = null;
    if (signing_key_path) {
      this._signingKey = loadPrivateKey(signing_key_path);
    }
    if (public_key_path) {
      try {
        this._publicKey = loadPublicKey(public_key_path);
      } catch (err) {
        throw new GatewayConfigError(
          `constitution.public_key_path '${public_key_path}' could not be loaded as an ` +
            `Ed25519 public key: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }

    // 2b. Authenticate the running policy BEFORE any receipt store,
    // escalation store or downstream is created.
    this._constitutionRef = this._buildConstitutionRef();
    const revision = this._authenticatePolicy(this._constitutionRef);
    const policyState = revision
      ? `authenticated (${revision.signature_scheme}, author ${revision.author_key_id.slice(0, 16)}, ` +
        `revision ${revision.revision_digest.slice(0, 16)})`
      : "unauthenticated";

    // 3. Receipt store / sink
    if (this._config.receipts?.store_path) {
      if (!this._receiptSink) {
        // Legacy config: wrap in LocalSQLiteSink
        process.stderr.write(
          "[sanna-gateway] DEPRECATED: receipts.store_path — use receiptSink constructor param instead\n",
        );
        this._receiptSink = new LocalSQLiteSink(this._config.receipts.store_path);
      }
      this._receiptStore = new ReceiptStore(
        this._config.receipts.store_path,
      );
    }

    // 3b. Content mode: resolved and validated in step 0.

    // 3c. Session workflow ID
    this._workflowId = `gw-${crypto.randomUUID()}`;
    this._agentSessionId = crypto.randomUUID();

    // 4. Escalation store
    if (this._config.escalation) {
      this._escalationStore = new EscalationStore({
        storePath: this._config.escalation.store_path,
        ttlSeconds: this._config.escalation.ttl_seconds,
        hmacSecret: this._config.escalation.hmac_secret,
      });
    }

    // 5. Call-receipt privacy: resolved and validated in step 0.

    // 6. Connect to downstreams
    for (const dsConfig of this._config.downstreams) {
      const connection = new DownstreamConnection(dsConfig);
      const cbOptions = this._config.circuit_breaker ?? {
        failure_threshold: 3,
        recovery_timeout_ms: 60_000,
        half_open_max: 1,
      };
      const circuitBreaker = new CircuitBreaker({
        failureThreshold: cbOptions.failure_threshold,
        recoveryTimeoutMs: cbOptions.recovery_timeout_ms,
        halfOpenMax: cbOptions.half_open_max,
      });

      circuitBreaker.onStateChange((from, to) => {
        process.stderr.write(
          `[sanna-gateway] circuit breaker '${dsConfig.name}': ${from} → ${to}\n`,
        );
      });

      connection.onDisconnect((name) => {
        process.stderr.write(
          `[sanna-gateway] downstream '${name}' disconnected unexpectedly\n`,
        );
      });

      try {
        await connection.connect();
        const tools = await connection.listTools();

        this._downstreams.set(dsConfig.name, {
          config: dsConfig,
          connection,
          tools,
          circuitBreaker,
        });

        // Namespace and aggregate tools
        const nsTools = namespaceToolList(dsConfig.name, tools);
        for (const tool of nsTools) {
          const parsed = parseNamespacedTool(tool.name);
          this._allTools.push({
            name: tool.name,
            description: tool.description,
            inputSchema: injectJustificationParam(
              (tool.inputSchema as Record<string, unknown>) ?? {
                type: "object",
                properties: {},
              },
            ),
            downstream: parsed?.downstream ?? dsConfig.name,
            originalName: parsed?.tool ?? tool.name,
          });
        }
      } catch (err) {
        process.stderr.write(
          `[sanna-gateway] failed to connect downstream '${dsConfig.name}': ${
            err instanceof Error ? err.message : err
          }\n`,
        );
      }
    }

    // 7. Add meta-tools for escalation
    if (this._escalationStore) {
      this._allTools.push({
        name: META_TOOL_APPROVE,
        description: "Approve a pending escalation by providing its ID and token",
        inputSchema: {
          type: "object",
          properties: {
            escalation_id: { type: "string", description: "The escalation ID to approve" },
            token: { type: "string", description: "The HMAC verification token" },
          },
          required: ["escalation_id", "token"],
        },
        downstream: "_sanna",
        originalName: META_TOOL_APPROVE,
      });
      this._allTools.push({
        name: META_TOOL_DENY,
        description: "Deny a pending escalation by providing its ID and token",
        inputSchema: {
          type: "object",
          properties: {
            escalation_id: { type: "string", description: "The escalation ID to deny" },
            token: { type: "string", description: "The HMAC verification token" },
          },
          required: ["escalation_id", "token"],
        },
        downstream: "_sanna",
        originalName: META_TOOL_DENY,
      });
    }

    // 8. Register MCP handlers
    this._registerHandlers();

    process.stderr.write(
      `[sanna-gateway] started: ${this._downstreams.size} downstreams, ` +
      `${this._allTools.length} tools, mode=${this._config.enforcement.mode}, ` +
      `policy=${policyState}\n`,
    );
  }

  /**
   * Startup policy gate. Any mode other than explicit "advisory" /
   * "permissive" requires constitution.public_key_path and a
   * constitution_sig_v2 author signature verifying under it
   * (computeConstitutionRevision), and throws otherwise. Advisory /
   * permissive always start and warn; receipts record what `ref` (from
   * buildReceiptConstitutionRef) established. Returns the authenticated
   * revision, or null.
   */
  private _authenticatePolicy(ref: Record<string, unknown>): ConstitutionRevision | null {
    const mode = this._config.enforcement.mode;
    const enforced = mode !== "advisory" && mode !== "permissive";
    const fix =
      "Sign it with `sanna sign <constitution> --private-key <author-key>` and set " +
      "constitution.public_key_path to the author's public key, or set enforcement.mode " +
      "to 'advisory' or 'permissive' explicitly to run an unauthenticated policy.";
    if (enforced && !this._publicKey) {
      throw new GatewayConfigError(
        `enforcement.mode '${mode}' requires constitution.public_key_path (the trusted ` +
          `constitution author's Ed25519 public key). ${fix}`,
      );
    }

    let problem: string;
    switch (ref.signature_verified) {
      case "no_signature":
        problem = "Constitution signature verification failed: the constitution is unsigned.";
        break;
      case null:
        problem = "No constitution.public_key_path is configured; the author signature was not checked.";
        break;
      case false:
        problem = "Constitution signature verification failed under constitution.public_key_path.";
        break;
      default:
        try {
          const rev = computeConstitutionRevision(this._constitution, this._publicKey!);
          if (
            ref.scheme !== rev.signature_scheme ||
            ref.key_id !== rev.author_key_id ||
            ref.policy_hash !== rev.policy_hash
          ) {
            throw new Error(
              "Receipt constitution_ref does not match the authenticated constitution revision",
            );
          }
          return rev;
        } catch (err) {
          if (!(err instanceof ConstitutionApprovalError)) throw err;
          problem =
            `The author signature verifies (scheme '${String(ref.scheme)}') but does not ` +
            `authenticate the exact active revision: ${err.message} Legacy ` +
            "constitution_sig_v1 signatures remain valid for archival verification only.";
        }
    }

    if (enforced) throw new Error(`${problem} Enforced mode refuses to start. ${fix}`);
    process.stderr.write(
      `[sanna-gateway] WARNING: ${problem} Running in ${mode} mode without an authenticated ` +
        `revision (receipts record signature_verified=${JSON.stringify(ref.signature_verified)}).\n`,
    );
    return null;
  }

  /**
   * Get the underlying MCP Server instance (for testing with transports).
   */
  getServer(): Server {
    return this._server;
  }

  /**
   * Get the list of all aggregated tools.
   */
  getTools(): typeof this._allTools {
    return this._allTools;
  }

  /**
   * Graceful shutdown.
   */
  async stop(): Promise<void> {
    for (const [, entry] of this._downstreams) {
      await entry.connection.disconnect();
    }
    this._downstreams.clear();
    this._receiptStore?.close();
    await this._receiptSink?.close?.();
  }

  // ── Handler registration ─────────────────────────────────────────

  private _registerHandlers(): void {
    // tools/list handler: filter via authority + emit session_manifest on first call
    this._server.setRequestHandler(ListToolsRequestSchema, async () => {
      const escalationVisibility =
        this._constitution.authority_boundaries?.escalation_visibility ?? "visible";

      this._suppressedToolNames = new Set();

      const filtered = this._allTools.filter((t) => {
        const dsEntry = this._downstreams.get(t.downstream);
        if (!dsEntry) return true; // meta-tools (no downstream entry) always visible

        const policyOverride = resolveToolPolicy(
          t.originalName,
          dsEntry.config,
          this._config.enforcement.default_policy,
        );

        if (policyOverride === "deny") {
          this._suppressedToolNames.add(t.name);
          return false;
        }
        if (policyOverride === "escalate" && escalationVisibility === "suppressed") {
          this._suppressedToolNames.add(t.name);
          return false;
        }

        if (policyOverride === null) {
          const decision = evaluateAuthority(t.originalName, {}, this._constitution);
          if (decision.decision === "halt") {
            this._suppressedToolNames.add(t.name);
            return false;
          }
          if (decision.decision === "escalate" && escalationVisibility === "suppressed") {
            this._suppressedToolNames.add(t.name);
            return false;
          }
        }

        return true;
      });

      // SAN-359/SAN-380: fail-closed manifest emission; shared-promise prevents
      // concurrent tools/list calls from triggering duplicate emissions.
      if (!this._manifestEmitted) {
        if (!this._manifestEmitPromise) {
          this._manifestEmitPromise = (async () => {
            this._manifestEmitted = true;
            try {
              return await this._emitSessionManifest();
            } catch (err) {
              console.error(`session_manifest emission unexpected failure: ${err}`);
              this._manifestFailed = true;
              return false;
            }
          })();
        }
        const success = await this._manifestEmitPromise;
        if (!success) {
          return { tools: [] };
        }
      }

      // SAN-359: sticky fail-closed for the gateway lifecycle
      if (this._manifestFailed) {
        return { tools: [] };
      }

      return {
        tools: filtered.map((t) => ({
          name: t.name,
          description: t.description,
          inputSchema: t.inputSchema,
        })),
      };
    });

    // tools/call handler
    this._server.setRequestHandler(
      CallToolRequestSchema,
      async (request) => {
        const toolName = request.params.name;
        const rawArgs = (request.params.arguments ?? {}) as Record<
          string,
          unknown
        >;

        // Handle meta-tools
        if (META_TOOLS.has(toolName)) {
          return this._handleMetaTool(toolName, rawArgs);
        }

        return this._handleToolCall(toolName, rawArgs);
      },
    );
  }

  // ── Meta-tool handling ───────────────────────────────────────────

  private async _handleMetaTool(
    toolName: string,
    args: Record<string, unknown>,
  ) {
    if (!this._escalationStore) {
      return {
        content: [{ type: "text", text: "Escalation store not configured" }],
        isError: true,
      };
    }

    const id = String(args.escalation_id ?? "");
    const token = String(args.token ?? "");

    if (toolName === META_TOOL_APPROVE) {
      const ok = this._escalationStore.verifyAndApprove(id, token);
      if (ok) {
        // Re-execute the original tool call with escalation receipt as parent
        const esc = this._escalationStore.get(id);
        if (esc) {
          const escalationReceiptFp = this._escalationReceiptFingerprints.get(id);
          return this._handleToolCall(
            esc.tool_name,
            esc.args,
            true, // wasEscalated
            escalationReceiptFp ? [escalationReceiptFp] : undefined,
          );
        }
        return {
          content: [{ type: "text", text: `Escalation ${id} approved` }],
        };
      }
      return {
        content: [
          { type: "text", text: `Failed to approve escalation ${id}: invalid token or expired` },
        ],
        isError: true,
      };
    }

    if (toolName === META_TOOL_DENY) {
      const ok = this._escalationStore.verifyAndDeny(id, token);
      return {
        content: [
          {
            type: "text",
            text: ok
              ? `Escalation ${id} denied`
              : `Failed to deny escalation ${id}: invalid token or expired`,
          },
        ],
        isError: !ok,
      };
    }

    return {
      content: [{ type: "text", text: `Unknown meta-tool: ${toolName}` }],
      isError: true,
    };
  }

  // ── Main tool call interception ──────────────────────────────────

  private async _handleToolCall(
    namespacedName: string,
    rawArgs: Record<string, unknown>,
    wasEscalated = false,
    parentReceipts?: string[] | null,
  ) {
    // SAN-209: invocation_anomaly substitute path. Short-circuit BEFORE authority
    // evaluation when name is in _suppressedToolNames AND session_manifest fingerprint
    // is recorded. Handles both cannot_execute and must_escalate-visibility-suppressed
    // via single condition. Spec v1.5 Section 2.12 + 2.16.3.
    if (
      this._suppressedToolNames.has(namespacedName) &&
      this._manifestFullFingerprint !== null
    ) {
      await this._emitInvocationAnomaly(namespacedName);
      return {
        content: [{ type: "text", text: `Tool not available: ${namespacedName}` }],
        isError: true,
      };
    }

    // a. Parse namespace
    const parsed = parseNamespacedTool(namespacedName);
    if (!parsed) {
      return {
        content: [{ type: "text", text: `Invalid tool name: ${namespacedName}` }],
        isError: true,
      };
    }

    const entry = this._downstreams.get(parsed.downstream);
    if (!entry) {
      return {
        content: [
          {
            type: "text",
            text: `Unknown downstream: ${parsed.downstream}`,
          },
        ],
        isError: true,
      };
    }

    // b. Extract justification
    const { justification, cleanArgs } = extractJustification(rawArgs);

    // c. (redaction is applied at the receipt level, not on raw args; see
    //    buildGatewayReceiptContent in _buildReceipt)
    const processedArgs = cleanArgs;

    // d. Compute input hash for receipt triad
    const inputHash = computeInputHash(parsed.tool, processedArgs);

    // e. Evaluate authority
    const authorityDecision = evaluateAuthority(
      parsed.tool,
      processedArgs,
      this._constitution,
    );

    // f. Policy cascade
    const policyOverride = resolveToolPolicy(
      parsed.tool,
      entry.config,
      this._config.enforcement.default_policy,
    );

    // Map policy override to decision override
    let effectiveDecision = authorityDecision;
    if (policyOverride === "deny") {
      effectiveDecision = {
        decision: "halt",
        reason: `Policy override: tool '${parsed.tool}' is denied`,
        boundary_type: "cannot_execute",
      };
    } else if (policyOverride === "escalate" && !wasEscalated) {
      effectiveDecision = {
        decision: "escalate",
        reason: `Policy override: tool '${parsed.tool}' requires escalation`,
        boundary_type: "must_escalate",
      };
    }

    // In permissive mode, override all decisions to allow
    if (this._config.enforcement.mode === "permissive") {
      effectiveDecision = {
        decision: "allow",
        reason: "Permissive mode: all actions allowed",
        boundary_type: "uncategorized",
      };
    }

    // Receipt Triad for a receipt carrying exactly `checks`, so the reasoning
    // hash always covers the check results that receipt records. Receipts
    // emitted before forwarding have no observed output: no checks run for
    // them and they are authority-only (spec 2.16.2 / 2.16.3).
    const triadFor = (checks: CheckResult[]): ReceiptTriad =>
      buildReceiptTriad(
        inputHash,
        computeReasoningHash(effectiveDecision, checks, justification),
      );

    // g. Execute based on decision
    let toolResult: ToolCallResult | null = null;
    let wasAllowed = false;

    switch (effectiveDecision.decision) {
      case "halt": {
        // DENY — do not forward
        const triad = triadFor([]);
        const receipt = this._buildReceipt(
          parsed.tool,
          processedArgs,
          effectiveDecision,
          [],
          null,
          false,
          wasEscalated,
          triad,
          parentReceipts,
        );
        this._storeReceipt(receipt);

        if (this._config.enforcement.mode === "advisory") {
          // In advisory mode, still forward but note the violation
          break; // fall through to allow
        }

        return {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                status: "denied",
                reason: effectiveDecision.reason,
                receipt_id: receipt.receipt_id,
                receipt_triad: triad,
              }),
            },
          ],
          isError: true,
        };
      }

      case "escalate": {
        if (!wasEscalated) {
          // Create escalation
          if (this._escalationStore) {
            const esc = this._escalationStore.createEscalation(
              namespacedName,
              processedArgs,
              effectiveDecision.reason,
              this._constitution.identity?.agent_name ?? "unknown",
            );

            const triad = triadFor([]);
            const receipt = this._buildReceipt(
              parsed.tool,
              processedArgs,
              effectiveDecision,
              [],
              null,
              false,
              false,
              triad,
              parentReceipts,
            );
            this._storeReceipt(receipt);

            // Track escalation receipt fingerprint for chaining
            const escFp = receipt.full_fingerprint as string;
            if (escFp) {
              this._escalationReceiptFingerprints.set(esc.escalation_id, escFp);
            }

            // SAN-828: deliver the approval token out-of-band only. The
            // token must NEVER appear in the agent-visible response below —
            // doing so let the escalating agent recover its own token and
            // approve itself. "inline" is not a supported delivery channel;
            // the default is "stderr" (operator console, not the agent's
            // stdout/JSON-RPC channel), matching the Python gateway
            // (server.py _deliver_token / ["stderr"] default).
            const configuredMethods =
              this._config.escalation?.delivery_methods ?? ["stderr"];

            if (configuredMethods.includes("inline") && !this._inlineDeliveryWarned) {
              this._inlineDeliveryWarned = true;
              process.stderr.write(
                "[sanna-gateway] WARNING: escalation.delivery_methods lists " +
                  "'inline', which is unsupported and ignored -- inline " +
                  "delivery returned the approval token in the agent-visible " +
                  "response, allowing an agent to approve its own " +
                  "escalation. Configure an out-of-band channel (stderr, " +
                  "file, or webhook) instead.\n",
              );
            }
            const deliveryMethods = configuredMethods.filter(
              (m) => m !== "inline",
            );

            if (deliveryMethods.includes("stderr")) {
              // Mirror server.py:1263-1275 exactly: write directly to
              // process.stderr, not through a logger that could route
              // elsewhere (e.g. into the agent-visible channel).
              process.stderr.write(
                `[SANNA] Approval token for escalation ${esc.escalation_id}: ${esc.token}\n`,
              );
              process.stderr.write(
                "[SANNA] Provide this token to approve the action.\n",
              );
            }

            if (deliveryMethods.includes("webhook") && this._config.escalation?.webhook_url) {
              deliverTokenViaWebhook(
                {
                  escalation_id: esc.escalation_id,
                  tool_name: namespacedName,
                  reason: effectiveDecision.reason,
                  token: esc.token,
                  expires_at: esc.expires_at,
                },
                {
                  url: this._config.escalation.webhook_url,
                  headers: this._config.escalation.webhook_headers,
                },
              ).catch(() => {
                // Best-effort — webhook failure doesn't block the response
              });
            }

            if (deliveryMethods.includes("file")) {
              // Mirror server.py:1278-1283: file-based delivery is
              // self-approvable by any agent with file-reading tools.
              process.stderr.write(
                "[sanna-gateway] WARNING: writing approval token to file. " +
                  "File-based token delivery is insecure -- agents with " +
                  "file-reading tools can self-approve their own " +
                  "escalation.\n",
              );
              try {
                deliverTokenToFile(
                  {
                    escalation_id: esc.escalation_id,
                    tool_name: namespacedName,
                    reason: effectiveDecision.reason,
                    token: esc.token,
                    expires_at: esc.expires_at,
                  },
                  {
                    tokenFilePath: this._config.escalation?.token_file_path ?? "~/.sanna/pending_tokens.json",
                    maxPendingTokens: this._config.escalation?.max_pending_tokens,
                  },
                );
              } catch {
                // Best-effort — file delivery failure doesn't block the response
              }
            }

            if (deliveryMethods.length === 0) {
              // FAIL-CLOSED: no out-of-band channel is configured. Never
              // fall back to inline — leave the escalation pending and
              // unapprovable until an operator configures a real channel.
              process.stderr.write(
                `[sanna-gateway] WARNING: escalation ${esc.escalation_id} has ` +
                  "no out-of-band delivery channel configured (delivery_methods " +
                  "is empty after removing unsupported 'inline'); it cannot be " +
                  "approved until stderr, file, or webhook delivery is " +
                  "configured. Leaving it pending.\n",
              );
            }

            return {
              content: [
                {
                  type: "text",
                  text: JSON.stringify({
                    status: "escalated",
                    reason: effectiveDecision.reason,
                    escalation_id: esc.escalation_id,
                    expires_at: esc.expires_at,
                    receipt_id: receipt.receipt_id,
                  }),
                },
              ],
            };
          }
          // No escalation store — treat as deny
          return {
            content: [
              {
                type: "text",
                text: `Escalation required but no escalation store configured: ${effectiveDecision.reason}`,
              },
            ],
            isError: true,
          };
        }
        // Was escalated and approved — fall through to forward
        break;
      }

      case "allow":
        break;
    }

    // Forward to downstream through circuit breaker
    try {
      toolResult = await entry.circuitBreaker.execute(() =>
        entry.connection.callTool(parsed!.tool, processedArgs),
      );
      wasAllowed = true;
    } catch (err) {
      if (err instanceof CircuitBreakerOpenError) {
        return {
          content: [
            {
              type: "text",
              text: `Downstream '${parsed.downstream}' circuit breaker is open`,
            },
          ],
          isError: true,
        };
      }
      return {
        content: [
          {
            type: "text",
            text: `Downstream error: ${err instanceof Error ? err.message : err}`,
          },
        ],
        isError: true,
      };
    }

    // h. Process result (redaction applied to a detached receipt copy in
    //    _buildReceipt; the agent still receives the raw result)
    const processedResult = toolResult;

    // i. Only the checks whose inputs the gateway actually observes: C2, C4
    //    and C5 over the observed downstream output against the loaded
    //    policy. C1 (context) and C3 (query) need inputs not visible at this
    //    boundary, so they are not run and not recorded -- checks_passed /
    //    checks_failed count evaluated checks only (spec 2.4). Without a
    //    suitable text output nothing is checked: authority-only receipt.
    const outputText = observedOutputText(processedResult);
    const checkOpts =
      outputText === null ? null : { output: outputText, constitution: this._constitution };
    const checkResults =
      checkOpts === null
        ? []
        : this._privacySafeChecks([
            checkC2ConstitutionalAlignment(checkOpts),
            checkC4OutputConsistency(checkOpts),
            checkC5ConstraintSatisfaction(checkOpts),
          ]);

    // j. Generate receipt with triad
    const triad = triadFor(checkResults);
    const receipt = this._buildReceipt(
      parsed.tool,
      processedArgs,
      effectiveDecision,
      checkResults,
      processedResult,
      wasAllowed,
      wasEscalated,
      triad,
      parentReceipts,
    );
    this._storeReceipt(receipt);

    // m. Return result with receipt metadata
    const resultContent = processedResult?.content ?? [];
    // Read the triad back from the emitted receipt's extensions (its new
    // fingerprint-covered location, SAN-848) rather than the local `triad`
    // variable, so the summary always reflects what the receipt itself
    // asserts.
    const emittedExtensions = (receipt as Record<string, unknown>).extensions as
      | Record<string, unknown>
      | undefined;
    const emittedGatewayExt = emittedExtensions?.["com.sanna.gateway"] as
      | Record<string, unknown>
      | undefined;
    resultContent.push({
      type: "text",
      text: JSON.stringify({
        _sanna_receipt: {
          receipt_id: receipt.receipt_id,
          status: receipt.status,
          receipt_triad: emittedGatewayExt?.receipt_triad ?? triad,
          enforcement_surface: (receipt as Record<string, unknown>).enforcement_surface,
          invariants_scope: (receipt as Record<string, unknown>).invariants_scope,
        },
      }),
    });

    return {
      content: resultContent,
      isError: processedResult?.isError ?? false,
    };
  }

  // ── Receipt building ─────────────────────────────────────────────

  private _buildReceipt(
    toolName: string,
    args: Record<string, unknown>,
    decision: AuthorityDecision,
    checks: CheckResult[],
    result: ToolCallResult | null,
    wasAllowed: boolean,
    wasEscalated: boolean,
    triad: ReceiptTriad,
    parentReceipts?: string[] | null,
  ): Record<string, unknown> {
    const correlationId = `gw-${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;

    const ENFORCEMENT_ACTION_MAP: Record<string, string> = {
      halt: "halted",
      escalate: "escalated",
      allow: "allowed",
    };
    const normalizedAction = ENFORCEMENT_ACTION_MAP[decision.decision] ?? decision.decision;

    // v2.0 Receipt Triad (SAN-848): embedded under extensions so it is
    // covered by the fingerprint that generateReceipt computes below --
    // NOT bolted on top-level after the fact (that produced schema-invalid,
    // fingerprint-uncovered receipts). Mirrors Python's
    // sanna.gateway.server._generate_receipt extensions["com.sanna.gateway"]
    // placement. _buildReceipt does not currently carry any other
    // extensions, but this spreads {"com.sanna.gateway": {...}} rather than
    // assigning it outright so a future addition to that namespace merges
    // instead of clobbering.
    // Call-receipt privacy (spec 2.11 / 2.14) on the fields the gateway
    // actually emits (inputs.args / outputs.content), applied BEFORE
    // generateReceipt so context_hash, output_hash and both fingerprints are
    // computed over the treated content (markers), or over the original
    // content for hashes_only, and before signing / persistence / export
    // (SEC-1). The live args and result are not mutated (raw semantics for
    // downstream, escalation and the agent-visible response).
    const { inputs, outputs, redactedFields, stripAfterDigest, contentMode } =
      buildGatewayReceiptContent(
        toolName,
        args,
        result ? result.content : null,
        this._callPrivacy,
      );

    const extensions: Record<string, unknown> = {
      "com.sanna.gateway": {
        receipt_triad: triad,
        // hashes_only: signed declaration that content was omitted and the
        // retained digests cannot be independently recomputed.
        ...(stripAfterDigest ? { content_omission: hashesOnlyContentOmission() } : {}),
      },
    };

    // Spec 2.16.2: with no checks only the authority decision was evaluated,
    // so the receipt's evidence is the enforcement record -- emitted even for
    // an allowed call ("allowed" keeps status PASS, as before).
    const authorityOnly = checks.length === 0;
    const declaredInvariantIds = this._constitution.invariants.map((inv) => inv.id);

    const receipt = generateReceipt({
      correlation_id: correlationId,
      inputs,
      outputs,
      checks,
      enforcement:
        wasAllowed && !authorityOnly
          ? undefined
          : {
              action: wasAllowed ? "allowed" : normalizedAction,
              reason: decision.reason,
              failed_checks: checks
                .filter((c) => !c.passed)
                .map((c) => c.check_id),
              enforcement_mode: configModeToEnforcementLevel(this._config.enforcement.mode),
              timestamp: new Date().toISOString(),
            },
      parent_receipts: parentReceipts,
      workflow_id: this._workflowId,
      constitution_ref: this._receiptConstitutionRef(),
      content_mode: contentMode,
      content_mode_source: contentMode ? "local_config" : null,
      enforcementSurface: "gateway",
      // Spec 2.16.2: with checks, the scope is never "full" -- the gateway
      // observes no reasoning context or instruction, so C1/C3 are not run.
      // With declared custom invariants generateReceipt derives "limited"
      // plus com.sanna.coverage (C2/C4/C5 carry no triggered_by, so each
      // declared invariant is reported not executed); with none there is
      // nothing to enumerate, so "limited" is asserted directly (a caller
      // floor, honored unchanged).
      invariantsScope: authorityOnly
        ? "authority_only"
        : declaredInvariantIds.length === 0
          ? "limited"
          : "full",
      declaredInvariantIds,
      agent_identity: { agent_session_id: this._agentSessionId },
      extensions,
    });

    const mutableReceipt = receipt as Record<string, unknown>;

    // hashes_only (spec 2.14): strip content to the schema-required empty
    // containers. context_hash / output_hash (fingerprint inputs) already hold
    // the honest digests of the original content, so both fingerprints stay
    // valid; the signature below covers the stripped receipt.
    if (stripAfterDigest) {
      mutableReceipt.inputs = {};
      mutableReceipt.outputs = {};
    }

    // Spec 2.11.2: declare exactly the paths that hold markers; absent when
    // nothing was redacted. Metadata (not a fingerprint field) but covered by
    // the Ed25519 signature applied below.
    if (redactedFields.length > 0) {
      mutableReceipt.redacted_fields = redactedFields;
    }

    // Sign if configured
    if (this._signingKey && this._config.receipts?.sign !== false) {
      return signReceipt(
        mutableReceipt,
        this._signingKey,
        this._constitution.identity?.agent_name ?? "sanna-gateway",
      );
    }

    return mutableReceipt;
  }

  /**
   * constitution_ref (spec 2.6) for the running constitution via core's
   * buildReceiptConstitutionRef under the configured author key:
   * signature_verified is true / false, null (no key, not checked) or
   * "no_signature". A stored policy_hash is carried verbatim; only an
   * unsigned constitution without one gets computeConstitutionHash of the
   * running policy, still marked "no_signature".
   */
  private _buildConstitutionRef(): Record<string, unknown> {
    const c = this._constitution;
    const ref = buildReceiptConstitutionRef(c, this._publicKey);
    const stored = c.policy_hash;
    if (ref.signature_verified === "no_signature" && (typeof stored !== "string" || stored === "")) {
      ref.policy_hash = computeConstitutionHash(c);
    }
    return ref;
  }

  /**
   * Check evidence can quote output content (C2 lists matched output words).
   * When call-receipt privacy protects the output (hashes_only, or markers
   * covering result_text), evidence is withheld; check_id / passed /
   * severity (the reasoning-hash inputs) and the count-only details stay.
   */
  private _privacySafeChecks(checks: CheckResult[]): CheckResult[] {
    const p = this._callPrivacy;
    const outputProtected =
      p.kind === "hashes_only" || (p.kind === "markers" && p.fields.includes("result_text"));
    return outputProtected ? checks.map((c) => ({ ...c, evidence: null })) : checks;
  }

  /** Per-receipt copy of the startup constitution_ref (never shared/mutated). */
  private _receiptConstitutionRef(): Record<string, unknown> | undefined {
    return this._constitutionRef ? { ...this._constitutionRef } : undefined;
  }

  private async _emitSessionManifest(): Promise<boolean> {
    // Use originalName so evaluateAuthority can match against constitution patterns.
    // Namespaced names (e.g. "echo_echo") normalize differently from "echo" and
    // would not match constitution entries like cannot_execute: ["echo"].
    const mcpToolNames = this._allTools.map((t) => t.originalName);
    const constitutionRef = this._receiptConstitutionRef();

    try {
      const manifestExt = generateManifest(
        this._constitution,
        mcpToolNames,
        ["mcp"],
        this._contentMode ?? undefined,
      ) as unknown as Record<string, unknown>;

      const correlationId = `manifest-${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;

      const receipt = generateReceipt({
        correlation_id: correlationId,
        inputs: { query: "session_manifest" },
        outputs: { content: null },
        checks: [],
        status: "PASS",
        workflow_id: this._workflowId,
        constitution_ref: constitutionRef,
        content_mode: this._contentMode,
        content_mode_source: this._contentMode ? "local_config" : null,
        enforcementSurface: "gateway",
        invariantsScope: "none",
        extensions: { "com.sanna.manifest": manifestExt },
        event_type: "session_manifest",
        agent_identity: { agent_session_id: this._agentSessionId },
      }) as Record<string, unknown>;

      // SAN-209 Issue 18: capture full_fingerprint BEFORE persistence so anomaly
      // receipts can chain even if sink fails.
      this._manifestFullFingerprint = receipt.full_fingerprint as string;

      let finalReceipt: Record<string, unknown> = receipt;
      if (this._signingKey && this._config.receipts?.sign !== false) {
        finalReceipt = signReceipt(
          receipt,
          this._signingKey,
          this._constitution.identity?.agent_name ?? "sanna-gateway",
        );
      }

      this._storeReceipt(finalReceipt);
      return true;
    } catch (err) {
      console.error(`session_manifest emission failed: ${err}`);
      this._manifestFailed = true;
      // Best-effort FAIL receipt for audit trail
      try {
        const correlationId = `manifest-${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
        const failManifestExt = { version: "0.1", composition_basis: "static", surfaces: {} };
        const failReceipt = generateReceipt({
          correlation_id: correlationId,
          inputs: { query: "session_manifest" },
          outputs: { content: null },
          checks: [],
          status: "FAIL",
          workflow_id: this._workflowId,
          constitution_ref: this._receiptConstitutionRef(),
          content_mode: this._contentMode,
          content_mode_source: this._contentMode ? "local_config" : null,
          enforcementSurface: "gateway",
          invariantsScope: "none",
          extensions: { "com.sanna.manifest": failManifestExt },
          event_type: "session_manifest",
          agent_identity: { agent_session_id: this._agentSessionId },
        }) as Record<string, unknown>;
        // Reaching this catch means the primary manifest was never handed to
        // the sink (signing or synchronous persistence threw), even if its
        // fingerprint was already captured above. invocation_anomaly receipts
        // must chain to the session_manifest actually emitted -- this FAIL
        // receipt -- or their parent_receipts can never resolve (spec 6.7).
        this._manifestFullFingerprint = failReceipt.full_fingerprint as string;
        this._storeReceipt(failReceipt);
      } catch (failErr) {
        console.error(`session_manifest FAIL receipt also failed: ${failErr}`);
      }
      return false;
    }
  }

  private async _emitInvocationAnomaly(attemptedTool: string): Promise<void> {
    const correlationId = `anomaly-${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
    const timestamp = new Date().toISOString();

    // Spec 2.22.5: the attempted name is protected under redacted /
    // hashes_only. inputs.query must carry the same treated value as
    // attempted_tool, not a cleartext duplicate.
    const treatedAttemptedTool = redactAttemptedField(attemptedTool, this._contentMode);

    const receipt = generateReceipt({
      correlation_id: correlationId,
      inputs: { query: `tools/call name=${treatedAttemptedTool}` },
      outputs: { response: "" },
      checks: [],
      status: "FAIL",
      parent_receipts: [this._manifestFullFingerprint!],
      constitution_ref: this._receiptConstitutionRef(),
      enforcementSurface: "gateway",
      invariantsScope: "authority_only",
      event_type: "invocation_anomaly",
      enforcement: {
        action: "halted",
        reason: "tool_suppressed_by_constitution",
        failed_checks: [],
        enforcement_mode: "halt",
        timestamp,
      },
      extensions: {
        "com.sanna.anomaly": {
          attempted_tool: treatedAttemptedTool,
          suppression_basis: "session_manifest",
        },
      },
      agent_identity: { agent_session_id: this._agentSessionId },
    }) as Record<string, unknown>;

    if (this._contentMode) {
      receipt.content_mode = this._contentMode;
      receipt.content_mode_source = "local_config";
    }

    let finalReceipt: Record<string, unknown> = receipt;
    if (this._signingKey && this._config.receipts?.sign !== false) {
      finalReceipt = signReceipt(
        receipt,
        this._signingKey,
        this._constitution.identity?.agent_name ?? "sanna-gateway",
      );
    }

    try {
      this._storeReceipt(finalReceipt);
    } catch (exc) {
      console.error(`invocation_anomaly receipt persist failed: ${exc}`);
    }
  }

  private _storeReceipt(receipt: Record<string, unknown>): void {
    if (this._receiptSink) {
      this._receiptSink.store(receipt as unknown as Receipt).catch(() => {
        // Best-effort persistence
      });
    } else if (this._receiptStore) {
      try {
        this._receiptStore.save(receipt as unknown as Receipt);
      } catch {
        // Best-effort persistence
      }
    }
  }
}
