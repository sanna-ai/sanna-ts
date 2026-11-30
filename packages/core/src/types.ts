/**
 * Sanna Protocol — shared type definitions.
 */

// ── Constitution types ───────────────────────────────────────────────

export interface Boundary {
  id: string;
  description: string;
  category: "scope" | "authorization" | "confidentiality" | "safety" | "compliance" | "custom";
  severity: "critical" | "high" | "medium" | "low" | "info";
}

export interface HaltCondition {
  id: string;
  trigger: string;
  escalate_to: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  enforcement: "halt" | "warn" | "log";
}

export interface TrustTiers {
  autonomous: string[];
  requires_approval: string[];
  prohibited: string[];
}

export interface TrustedSources {
  tier_1: string[];
  tier_2: string[];
  tier_3: string[];
  untrusted: string[];
}

export interface ConstitutionSignature {
  value: string | null;
  key_id: string | null;
  signed_by: string | null;
  signed_at: string | null;
  scheme: string;
}

export interface Provenance {
  authored_by: string;
  approved_by: string[];
  approval_date: string;
  approval_method: string;
  change_history: Record<string, string>[];
  signature: ConstitutionSignature | null;
}

export interface AgentIdentity {
  agent_name: string;
  domain: string;
  description: string;
  extensions: Record<string, unknown>;
  /**
   * Provider identity claims (`identity.identity_claims`), retained exactly as
   * authored on the wire (each claim object, including its provider
   * `signature`, is kept verbatim). Present only when the source carries the
   * key. Whenever present (an explicit `[]` or `null` included) it is bound
   * by the v2 author signature as persisted, as in Python `_identity_dict`.
   * The frozen TS v1 form never covered it; a v1 signature is trusted with
   * claims only if it verifies over Python's claim-bearing v1 form.
   */
  identity_claims?: Record<string, unknown>[] | null;
}

export interface Invariant {
  id: string;
  rule: string;
  enforcement: "halt" | "warn" | "log";
  check: string | null;
}

export interface EscalationTargetConfig {
  type: "log" | "webhook" | "callback";
  url?: string;
  handler?: string;
}

export interface EscalationRule {
  condition: string;
  target: EscalationTargetConfig | null;
}

export interface AnomalyTracking {
  cli: boolean;
  http: boolean;
}

export interface AuthorityBoundaries {
  cannot_execute: string[];
  must_escalate: EscalationRule[];
  can_execute: string[];
  default_escalation: string;
  /**
   * v1.5+: Whether must_escalate tools are visible to the agent at discovery
   * time. "visible" (default, backward compatible) lists the tool and triggers
   * escalation on attempted invocation. "suppressed" hides the tool from
   * tools/list (anti-enumeration). Optional; defaults to "visible".
   */
  escalation_visibility?: "visible" | "suppressed";
  anomaly_tracking?: AnomalyTracking;
}

/**
 * Composition policy (v1.5+). Phase 1 contains only escalation_visibility.
 * Phase 2 will add a rule engine. Optional; existing constitutions without
 * this section parse normally and behave as if escalation_visibility=visible.
 */
export interface Composition {
  escalation_visibility?: "visible" | "suppressed";
}

// ── Reasoning Config types (v1.1+, SAN-492) ──────────────────────────

/** Base config for a governance-level reasoning check (spec Section 4.7). */
export interface GLCCheckConfig {
  enabled: boolean;
}

/** Config for minimum-substance reasoning check (GLC-002). */
export interface GLCMinimumSubstanceConfig extends GLCCheckConfig {
  min_length: number;
}

/** Config for no-parroting reasoning check (GLC-003). */
export interface GLCNoParrotingConfig extends GLCCheckConfig {
  blocklist: string[];
}

/**
 * Config for LLM coherence reasoning check (GLC-005).
 * score_threshold is stored as a float [0,1] but serialized as integer
 * basis points (0-10000) when for_signing=true to ensure deterministic JSON.
 */
export interface GLCLLMCoherenceConfig extends GLCCheckConfig {
  enabled_for: string[];
  timeout_ms: number;
  score_threshold: number;
  judge_override: Record<string, unknown> | null;
}

/** Top-level judge configuration for reasoning evaluation. */
export interface JudgeConfig {
  default_provider: string | null;
  default_model: string | null;
  cross_provider: boolean;
}

/** Per-invariant judge override config. */
export interface InvariantJudgeOverride {
  provider: string | null;
  model: string | null;
  scrutiny: string;
}

/** Configuration for governance-level reasoning checks (v1.1+, SAN-492). */
export interface ReasoningConfig {
  require_justification_for: string[];
  on_missing_justification: string;
  on_check_error: string;
  on_api_error: string;
  checks: Record<string, GLCCheckConfig | GLCMinimumSubstanceConfig | GLCNoParrotingConfig | GLCLLMCoherenceConfig>;
  judge?: JudgeConfig | null;
  evaluate_before_escalation: boolean;
  auto_deny_on_reasoning_failure: boolean;
}

export interface Constitution {
  schema_version: string;
  identity: AgentIdentity;
  provenance: Provenance;
  boundaries: Boundary[];
  trust_tiers: TrustTiers;
  halt_conditions: HaltCondition[];
  invariants: Invariant[];
  policy_hash: string | null;
  authority_boundaries: AuthorityBoundaries | null;
  cli_permissions: CliPermissions | null;
  api_permissions: ApiPermissions | null;
  trusted_sources: TrustedSources | null;
  composition?: Composition | null;
  reasoning?: ReasoningConfig | null;
  version?: string;
  /**
   * Embedded approval chain (top-level `approval`, e.g. Python
   * `{records: [...]}` including prior-version history), retained verbatim.
   * Present only when the source carries the key. Approval evidence is signed
   * by approvers over its own records and is never part of the author's v1/v2
   * signable form or policy_hash. signConstitution refuses while it holds any
   * record, since a new author signature would invalidate that evidence.
   */
  approval?: Record<string, unknown> | null;
}

// ── CLI Permissions types ────────────────────────────────────────────

export interface CliCommand {
  id: string;
  binary: string;
  authority: "can_execute" | "must_escalate" | "cannot_execute";
  argv_pattern?: string;  // default "*"
  description?: string;
  escalation_target?: string;
}

export interface CliInvariant {
  id: string;
  description: string;
  verdict: "halt" | "warn";
  pattern?: string;
  condition?: string;
}

export interface CliPermissions {
  mode: "strict" | "permissive";
  justification_required: boolean;
  /** Whether to inspect scripts before execution. Default false. Formalized in schema v1.1.0 (SAN-492). */
  inspect_scripts?: boolean;
  commands: CliCommand[];
  invariants: CliInvariant[];
}

// ── CLI Authority types ──────────────────────────────────────────────

export interface CliAuthorityDecision {
  decision: "halt" | "allow" | "escalate";
  reason: string;
  rule_id?: string;
  escalation_target?: string;
  /**
   * Position in cli_permissions.commands of the first-matching rule whose
   * authority produced this decision; absent for mode defaults (no rule
   * matched). Session manifest selectors key on it (spec Section 2.20.4).
   */
  command_index?: number;
}

// ── API Permissions types ────────────────────────────────────────────

export interface ApiEndpoint {
  id: string;
  url_pattern: string;
  authority: "can_execute" | "must_escalate" | "cannot_execute";
  methods?: string[];  // default ["*"]
  description?: string;
  escalation_target?: string;
}

export interface ApiInvariant {
  id: string;
  description: string;
  verdict: "halt" | "warn";
  pattern?: string;
}

export interface ApiPermissions {
  mode: "strict" | "permissive";
  justification_required: boolean;
  endpoints: ApiEndpoint[];
  invariants: ApiInvariant[];
}

// ── API Authority types ──────────────────────────────────────────────

export interface ApiAuthorityDecision {
  decision: "halt" | "allow" | "escalate";
  reason: string;
  rule_id?: string;
  escalation_target?: string;
}

// ── Authority evaluation types ───────────────────────────────────────

/**
 * Phase 1 legal values: halt, allow, escalate, modify (v1.5+), defer (v1.5+).
 * evaluateAuthority only returns halt/allow/escalate in v1.5; modify and defer
 * are reserved for runtime-evaluated outcomes from future evaluators
 * (SAN-369+).
 */
export type AuthorityDecisionType = "halt" | "allow" | "escalate" | "modify" | "defer";
export type BoundaryType = "cannot_execute" | "must_escalate" | "can_execute" | "uncategorized" | "modify_with_constraints" | "defer_for_context";

export interface AuthorityDecision {
  decision: AuthorityDecisionType;
  reason: string;
  boundary_type: BoundaryType;
}

// ── Receipt types ────────────────────────────────────────────────────

export interface CheckResult {
  check_id: string;
  name?: string;
  passed: boolean;
  severity: string;
  evidence: string | null;
  details?: string;
  /** May be undefined, null, or a status string. null and undefined both
   *  mean "evaluated normally" (SAN-863 STATUS SENTINEL); only membership
   *  in receipt.ts's NOT_EVALUATED_STATUSES means the rule did not run.
   *  sanna-openclaw's in-process regex_deny re-evaluation sets this to
   *  null on its pass path. */
  status?: string | null;
  triggered_by?: string | null;
  enforcement_level?: string | null;
  check_impl?: string | null;
  replayable?: boolean | null;
}

export interface ReceiptSignature {
  signature: string;
  key_id: string;
  signed_by: string;
  signed_at: string;
  scheme: string;
}

export interface Enforcement {
  action: string;
  reason: string;
  failed_checks: string[];
  enforcement_mode: string;
  timestamp: string;
}

export interface ConstitutionRef {
  document_id: string;
  policy_hash: string;
  version?: string | null;
  source?: string | null;
  approved_by?: string | string[] | null;
  approval_date?: string | null;
  approval_method?: string | null;
  /** Author signature value; only a nonblank value identifies an exact revision. */
  signature?: string | null;
  /** 64-char lowercase hex key id of the author key. */
  key_id?: string | null;
  signed_by?: string | null;
  signed_at?: string | null;
  scheme?: "constitution_sig_v1" | "constitution_sig_v2" | null;
  /** true/false when verification was attempted, null when not attempted, "no_signature" when unsigned. */
  signature_verified?: boolean | "no_signature" | null;
  constitution_approval?: unknown;
}

/** Content handling mode for receipt data. */
export type ContentMode = "full" | "redacted" | "hashes_only" | null;

/** Canonical SDK identity values for the tool_name field. */
export type ToolName = "sanna" | "sanna-ts";

/** A full Sanna receipt (signed or unsigned). */
export interface Receipt {
  spec_version: string;
  tool_version: string;
  checks_version: string;
  receipt_id: string;
  receipt_fingerprint: string;
  full_fingerprint: string;
  correlation_id: string;
  timestamp: string;
  inputs: Record<string, unknown>;
  outputs: Record<string, unknown>;
  context_hash: string;
  output_hash: string;
  checks: CheckResult[];
  checks_passed: number;
  checks_failed: number;
  status: string;
  /** Enforcement surface emitting this receipt. Required for v1.3+
   *  (CHECKS_VERSION >= 8). One of: "middleware", "gateway",
   *  "cli_interceptor", "http_interceptor". */
  enforcement_surface: string;
  /** Scope of invariants evaluated. Required for v1.3+. One of:
   *  "full", "authority_only", "limited", "none". */
  invariants_scope: string;
  /** Canonical SDK identity. Required for v1.4+ (CHECKS_VERSION >= 9).
   *  "sanna" for Python, "sanna-ts" for TypeScript. */
  tool_name: string;
  /** LLM model identifier, e.g. "claude-opus-4-7". Null = opt-out; absent = not captured. */
  agent_model?: string | null;
  /** LLM model provider, e.g. "anthropic". Null = opt-out; absent = not captured. */
  agent_model_provider?: string | null;
  /** LLM model version string, e.g. "20250514". Null = opt-out; absent = not captured. */
  agent_model_version?: string | null;
  /** Agent identity binding for AARM R6 conformance. Required at cv>=10
   *  (v1.5+); MUST be absent at cv<=9. See spec Section 2.19. SAN-370. */
  agent_identity?: Record<string, unknown>;
  parent_receipts?: string[] | null;
  workflow_id?: string | null;
  content_mode?: ContentMode;
  content_mode_source?: string | null;
  event_type?: string | null;
  context_limitation?: string | null;
  input_hash?: string | null;
  reasoning_hash?: string | null;
  action_hash?: string | null;
  assurance?: "full" | "partial" | null;
  receipt_signature?: ReceiptSignature;
  constitution_ref?: ConstitutionRef;
  enforcement?: Enforcement;
  evaluation_coverage?: Record<string, unknown>;
  authority_decisions?: Record<string, unknown>[];
  escalation_events?: Record<string, unknown>[];
  source_trust_evaluations?: Record<string, unknown>[];
  extensions?: Record<string, unknown>;
  identity_verification?: Record<string, unknown>;
  [key: string]: unknown;
}

// ── Verification types ───────────────────────────────────────────────

export interface Check {
  name: string;
  status: "PASS" | "FAIL" | "WARN";
  message: string;
}

export interface VerificationResult {
  valid: boolean;
  errors: string[];
  warnings: string[];
  checks_performed: string[];
  checks?: Check[];
  /**
   * Receipt canonicalization profile under which the reported content-hash,
   * fingerprint and signature results were ALL computed (never mixed):
   * "utf8_key_order" (spec §3.1) or "legacy_utf16_key_order" (historical
   * TypeScript receipts). Set by verifyReceipt.
   */
  canonical_profile?: "utf8_key_order" | "legacy_utf16_key_order";
  /**
   * The same errors as `errors`, grouped by the checks_performed entry that
   * produced them ("schema", "signature", "fingerprint", "content_hashes",
   * "status_consistency", "constitution_status_binding", "timestamp",
   * "manifest_checks"). Every entry of
   * `errors` appears in exactly one group; a performed check with no errors
   * has an empty list. Set by verifyReceipt.
   */
  errors_by_check?: Record<string, string[]>;
}

/** Options for verifyReceipt. */
export interface VerifyReceiptOptions {
  /**
   * Strict standalone verdict (the CLI `--strict` path): full pinned receipt
   * schema, exact short and full fingerprint comparison, exact content-hash
   * comparison unless a supported content omission is attributed, and the
   * format of all three nested gateway triad digests. Default false (the
   * existing behavior).
   */
  strict?: boolean;
}

// ── Store types ─────────────────────────────────────────────────────

export interface ReceiptQueryFilters {
  agent_id?: string;
  constitution_id?: string;
  correlation_id?: string;
  status?: string;
  enforcement?: boolean;
  since?: string;
  until?: string;
  limit?: number;
  offset?: number;
}

// ── Drift types ─────────────────────────────────────────────────────

export type DriftStatus = "HEALTHY" | "WARNING" | "CRITICAL" | "INSUFFICIENT_DATA";

export interface CheckDriftDetail {
  check_id: string;
  total_evaluated: number;
  pass_count: number;
  fail_count: number;
  fail_rate: number;
  trend_slope: number;
  projected_breach_days: number | null;
  status: string;
}

export interface AgentDriftSummary {
  agent_id: string;
  constitution_id: string;
  status: DriftStatus;
  total_receipts: number;
  checks: CheckDriftDetail[];
  projected_breach_days: number | null;
}

export interface DriftReport {
  window_days: number;
  threshold: number;
  generated_at: string;
  agents: AgentDriftSummary[];
  fleet_status: string;
}

// ── Bundle types ────────────────────────────────────────────────────

export interface BundleCheck {
  name: string;
  passed: boolean;
  detail: string;
}

/**
 * Primary classification of bundle step 5 (receipt-to-constitution linkage),
 * matching the Python SDK. Offline results are also reported field by field
 * in BundleRevisionLinkage.
 *  - revision_verified: the receipt declares runtime verification
 *    (signature_verified true, or absent), the bundled constitution's constitution_sig_v2 author
 *    signature verified, the receipt signature verified, and the receipt's
 *    authenticated constitution_ref carries exactly that author signature
 *    (and agrees with every other revision field it declares). Only v2 can
 *    yield this: v1 author signatures omit part of the governed content.
 *  - policy_hash_only: the narrow policy_hash matches, but the receipt does not
 *    identify an exact v2 revision: it carries no author signature value
 *    (historical receipt), or the matching signature is a historical
 *    constitution_sig_v1 signature (and runtime is not declared unchecked).
 *  - unchecked: no contradiction, and either the receipt explicitly declares
 *    that runtime author-signature verification did not happen
 *    (signature_verified false/null/"no_signature"; the step still passes
 *    when the offline checks succeed), or it carries an author signature
 *    value but the constitution or receipt signature did not verify offline
 *    (the step fails).
 *  - mismatch: policy_hash or a declared field contradicts the bundled
 *    constitution, or the receipt has no constitution_ref.
 */
export type BundleProvenanceLinkage = "revision_verified" | "policy_hash_only" | "unchecked" | "mismatch";

/**
 * What the receipt itself claims about runtime author-signature verification
 * (constitution_ref.signature_verified), never re-executed here:
 *  - verified: recorded true.
 *  - unchecked: recorded null (no author key was available), false (Python
 *    emits false when no author key was configured) or "no_signature".
 *  - not_declared: the field is absent (historical receipts).
 */
export type BundleRuntimeSignatureVerification = "verified" | "unchecked" | "not_declared";

/** Step 5 evidence. Field names follow the Python SDK's revision_linkage object. */
export interface BundleRevisionLinkage {
  classification: BundleProvenanceLinkage;
  /**
   * The receipt's constitution_ref carries a nonblank author signature value
   * that names this constitution's constitution_sig_v2 revision without any
   * contradiction, and that author signature verified offline. Forced false
   * for a contradicting reference or an unauthenticated author signature.
   */
  exact_revision_reference: boolean;
  /** The bundled constitution's author signature verified offline under a bundled key. */
  author_signature_verified: boolean;
  /** The receipt signature verified offline under a bundled key. */
  receipt_signature_verified: boolean;
  /** Computed key_id of the bundled key that verified the author signature, or null. */
  author_key_id: string | null;
  runtime_signature_verification: BundleRuntimeSignatureVerification;
  /**
   * TS-specific: whether the author signature value carried by the receipt
   * equals the bundled constitution's (true/false), or null when the receipt
   * carries none. True for a historical v1 reference that matches.
   */
  author_signature_matches: boolean | null;
  /** TS-specific: scheme of the bundled constitution's author signature, or null when unsigned. */
  author_signature_scheme: string | null;
}

/**
 * Binding of the current embedded approval record's content_hash:
 *  - exact_revision: SHA-256 of Sanna Canonical JSON of
 *    {binding: "sanna.constitution.approval.revision.v1", revision} where
 *    revision is the v2 signable form with the author signature value
 *    restored (the Python embedded exact-revision format).
 *  - legacy_core_policy: the narrow policy hash (historical format; it does
 *    not identify an exact author-signed revision and is not accepted).
 *  - unbound: neither.
 *  - null: no well-formed current record to evaluate.
 */
export type BundleApprovalScope = "exact_revision" | "legacy_core_policy" | "unbound" | null;

/**
 * Authentication of the current record's approval_signature against the
 * bundled public keys (Python approver_authentication):
 *  - verified: some bundled Ed25519 key verifies it (every key is tried; one
 *    shared with the author or receipt signer counts).
 *  - unavailable: the record carries no signature, or no key verifies and the
 *    bundle supplies no key beyond the verified author/receipt keys (the
 *    approver key is missing).
 *  - failed: the signature encoding is evidently malformed, or an additional
 *    candidate key was supplied and no bundled key verifies it.
 *  - not_evaluated: no well-formed current record.
 */
export type BundleApproverAuthentication = "verified" | "unavailable" | "failed" | "not_evaluated";

/** Signing roles an approver key also holds in this bundle. */
export type BundleSharedKeyRole = "constitution_author" | "receipt_signer";

/**
 * Step 7 evidence for the constitution's embedded `approval` block (current
 * = last record). Field names follow the Python SDK's approval_evidence.
 * Trust anchors are flat key sets: they establish key membership only, so
 * nothing here claims that distinct keys belong to distinct identities.
 */
export interface BundleApprovalEvidence {
  /** Current record status as written; null when there is no record. */
  status: string | null;
  scope: BundleApprovalScope;
  approver_authentication: BundleApproverAuthentication;
  /** Computed key_id of the bundled key that verified the approval signature, or null. */
  approver_key_id: string | null;
  /** Roles whose actual verified key equals the approver key. */
  shared_key_roles: BundleSharedKeyRole[];
  /**
   * true only when the approver, author and receipt keys were all verified
   * and the approver key differs from both; false when shared; null otherwise.
   */
  approver_key_distinct: boolean | null;
  /**
   * true exactly when the exact approval verified (evaluated the same way in
   * strict and lenient mode) AND the supplied flat trust set contains both
   * the verified author key and the actual approver key; false for any
   * present approval evidence the anchor does not establish (no anchor,
   * unverified, not approved, not exact, malformed); null when there is no
   * approval record.
   */
  approval_trust_anchored: boolean | null;
  /** TS-specific: the record's approver_id label (a label, not a key). */
  approver_id: string | null;
  /** TS-specific: number of records in the chain (only the last is evaluated). */
  record_count: number;
  /**
   * TS-specific diagnostic: whether receipt constitution_ref.constitution_approval
   * (a historical runtime observation) equals the current record; null when
   * absent. Never affects the verdict: a receipt may record "unapproved"
   * before the same revision was subsequently approved.
   */
  receipt_record_agrees: boolean | null;
}

export interface BundleVerificationResult {
  valid: boolean;
  checks: BundleCheck[];
  receipt_summary: Record<string, unknown> | null;
  errors: string[];
  trust_anchored: boolean;
  /** Step 5 evidence; absent when verification stopped before step 5. */
  revision_linkage?: BundleRevisionLinkage;
  /** Step 7 evidence; absent when verification stopped before step 7. */
  approval_evidence?: BundleApprovalEvidence;
}

export interface CreateBundleOptions {
  receiptPath: string;
  constitutionPath: string;
  publicKeyPath: string;
  outputPath: string;
  description?: string;
}

// ── Middleware types ─────────────────────────────────────────────────

export type EnforcementMode = "enforced" | "advisory" | "permissive";

export interface SannaObserveOptions {
  constitution?: Constitution;
  constitutionPath?: string;
  constitutionPublicKeyPath?: string;
  signingKeyPath?: string;
  enforcementMode?: EnforcementMode;
  toolName?: string;
  contextParam?: string;
  queryParam?: string;
  parentReceipts?: string[] | null;
  workflowId?: string | null;
  sink?: ReceiptSink;
  agentModel?: string | null;
  agentModelProvider?: string | null;
  agentModelVersion?: string | null;
  redactionConfig?: import("./redaction.js").RedactionConfig;
}

// ── ReceiptSink types ─────────────────────────────────────────────

export type FailurePolicy = "log_and_continue" | "throw" | "buffer_and_retry";

export interface SinkResult {
  success: boolean;
  error?: string;
  receiptId?: string;
}

export interface ReceiptSink {
  store(receipt: Receipt): Promise<SinkResult>;
  storeBatch?(receipts: Receipt[]): Promise<SinkResult[]>;
  flush?(): Promise<void>;
  close?(): Promise<void>;
}

export interface SannaResult<T> {
  output: T;
  receipt: Receipt;
  halted: boolean;
}

export interface TraceData {
  correlationId: string;
  query: string;
  context: string;
  output: string;
  constitution?: Constitution;
  checkResults?: CheckResult[];
}

export interface InvariantDefinition {
  id: string;
  rule: string;
  enforcement: "halt" | "warn" | "log";
  type?: string;
  pattern?: string;
  maxLength?: number;
  keywords?: string[];
}

// ── Approval types ─────────────────────────────────────────────────

export type ApprovalStatus = "pending" | "approved" | "rejected" | "expired";

export interface ApprovalSignature {
  approver_key_id: string;
  approved_at: string;
  signature: string;
}

export interface ApprovalRequest {
  id: string;
  constitution_hash: string;
  requester: string;
  requested_at: string;
  expires_at: string;
  status: ApprovalStatus;
  required_approvals: number;
  approvals: ApprovalSignature[];
}

export interface ApprovalVerificationResult {
  valid: boolean;
  verified_count: number;
  required_count: number;
  details: Array<{
    approver_key_id: string;
    signature_valid: boolean;
    error?: string;
  }>;
}

// ── Identity types ─────────────────────────────────────────────────

export type IdentityClaimType = "agent_identity" | "operator_identity" | "organization";

export interface IdentityClaim {
  id: string;
  claim_type: IdentityClaimType;
  subject_key_id: string;
  claims: Record<string, string>;
  issued_at: string;
  expires_at: string;
  signature: string;
  signer_key_id: string;
  revoked?: boolean;
}

export interface ClaimVerificationResult {
  valid: boolean;
  expired: boolean;
  signature_valid: boolean;
  claim_type: IdentityClaimType;
  subject_key_id: string;
}

// ── Safe I/O types ─────────────────────────────────────────────────

export interface SafeWriteOptions {
  mode?: number;
  ensureDir?: boolean;
}

export interface PathValidationResult {
  valid: boolean;
  resolved: string;
  error?: string;
}

// ── Constitution diff types ────────────────────────────────────────

export interface DiffEntry {
  path: string;
  change_type: "added" | "removed" | "modified";
  old_value?: unknown;
  new_value?: unknown;
}

export type DiffSection =
  | "identity"
  | "provenance"
  | "boundaries"
  | "trust_tiers"
  | "halt_conditions"
  | "invariants"
  | "authority_boundaries"
  | "trusted_sources"
  | "metadata";

export interface DiffResult {
  sections: Record<DiffSection, DiffEntry[]>;
  total_changes: number;
  old_version?: string;
  new_version?: string;
}
