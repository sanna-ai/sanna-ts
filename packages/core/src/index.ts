// @sanna-ai/core -- Sanna protocol SDK

export {
  generateManifest,
  getSuppressedPatterns,
  MANIFEST_VERSION,
  VALID_SUPPRESSION_REASONS,
  SUPPRESSION_REASON_CANNOT_EXECUTE,
  SUPPRESSION_REASON_POLICY_DENIED,
  SUPPRESSION_REASON_ESCALATION_SUPPRESSED,
  SUPPRESSION_REASON_SERVER_DEFAULT_DENIED,
  SUPPRESSION_REASON_CONSTITUTION_INVALID,
  SUPPRESSION_REASON_CONTENT_MODE_REDACTED,
  SUPPRESSION_REASON_UNKNOWN,
} from "./manifest.js";

export type {
  Manifest,
  McpSurface,
  CliSurface,
  HttpSurface,
  Surfaces,
} from "./manifest.js";

export {
  EMPTY_HASH,
  canonicalize,
  hashBytes,
  hashContent,
  hashObj,
  canonicalizeReceipt,
  hashReceiptObj,
  RECEIPT_CANONICAL_PROFILE,
  LEGACY_RECEIPT_CANONICAL_PROFILE,
} from "./hashing.js";

export type { ReceiptCanonicalProfile } from "./hashing.js";

export {
  generateKeypair,
  sign,
  verify,
  loadPrivateKey,
  loadPublicKey,
  getKeyId,
  exportPrivateKeyPem,
  exportPublicKeyPem,
} from "./crypto.js";

export type { SannaKeypair, KeyObject } from "./crypto.js";

export {
  loadConstitution,
  parseConstitution,
  validateConstitutionData,
  verifyConstitutionSignature,
  listV1UnboundControls,
  computeFileContentHash,
  signConstitution,
  saveConstitution,
  computeConstitutionHash,
  inspectConstitutionPolicyHash,
} from "./constitution.js";

export type {
  ConstitutionPolicyHashStatus,
  ConstitutionPolicyHashInspection,
  LegacyPolicyHashScope,
} from "./constitution.js";

export {
  evaluateAuthority,
  matchesAction,
  normalizeAuthorityName,
} from "./evaluator.js";

export {
  generateReceipt,
  signReceipt,
  computeFingerprints,
  computeFingerprintInput,
  SPEC_VERSION,
  CHECKS_VERSION,
  TOOL_VERSION,
  TOOL_NAME,
} from "./receipt.js";

export type { ReceiptParams } from "./receipt.js";

export { verifyReceipt, verifyReceiptSet, checkGatewayRedactionMarkersCorrect } from "./verifier.js";
export { verifySessionManifestReceipt, verifyInvocationAnomalyReceipt } from "./verifier-manifest.js";

export { ReceiptStore } from "./store.js";

export {
  DriftAnalyzer,
  calculateSlope,
  projectBreach,
  formatDriftReport,
  exportDriftReport,
} from "./drift.js";

export {
  createBundle,
  verifyBundle,
} from "./bundle.js";

export {
  checkC1ContextGrounding,
  checkC2ConstitutionalAlignment,
  checkC3InstructionAdherence,
  checkC4OutputConsistency,
  checkC5ConstraintSatisfaction,
  runCoherenceChecks,
} from "./checks.js";

export type { CoherenceCheckOptions } from "./checks.js";

export {
  loadInvariantChecks,
  runInvariantCheck,
  runAllInvariantChecks,
} from "./invariants.js";

export {
  registerInvariantEvaluator,
  getEvaluator,
  listEvaluators,
  clearEvaluators,
} from "./evaluator-registry.js";

export type { InvariantEvaluatorFn } from "./evaluator-registry.js";

export {
  LLMJudge,
  enableLlmChecks,
  registerLlmEvaluators,
  LLMEvaluationError,
} from "./evaluators/llm.js";

export type { LLMJudgeOptions } from "./evaluators/llm.js";

export { receiptToSpan, SannaSpanExporter } from "./otel-exporter.js";

export type { ReceiptSpanOptions } from "./otel-exporter.js";

export {
  JudgeVerdict,
  HeuristicJudge,
  ReasoningPipeline,
} from "./reasoning/index.js";

export type {
  JudgeResult,
  BaseJudge,
  ReasoningPipelineOptions,
  ReasoningResult,
} from "./reasoning/index.js";

export {
  sannaObserve,
  withSannaGovernance,
  SannaHaltError,
  buildTraceData,
} from "./middleware.js";

export {
  createApprovalRequest,
  signApproval,
  verifyApproval,
  isApprovalExpired,
  ApprovalStore,
  APPROVAL_ENVELOPE_FORMAT,
  APPROVAL_ENVELOPE_VERSION,
  ConstitutionApprovalError,
  computeConstitutionRevision,
  createConstitutionApproval,
  addConstitutionApproval,
  verifyConstitutionApproval,
  isConstitutionApprovalEnvelope,
  inspectApprovalSidecar,
  buildReceiptConstitutionRef,
  verifyReceiptRevisionLinkage,
  approvalChainVerdict,
  classifyEmbeddedApprovalClaim,
} from "./approval.js";

export type {
  CreateApprovalOptions,
  ApprovalStoreFilters,
  ConstitutionRevision,
  ConstitutionApprovalTerms,
  ConstitutionApprovalEntry,
  ConstitutionApprovalState,
  ConstitutionApprovalErrorCode,
  ConstitutionApprovalEnvelope,
  ConstitutionApprovalDetail,
  ConstitutionApprovalVerification,
  CreateConstitutionApprovalOptions,
  ConstitutionApprovalTimeOptions,
  ApprovalSidecarDiagnostics,
  ReceiptRevisionLinkage,
  ReceiptRevisionLinkageVerdict,
  ReceiptConstitutionReference,
  ApprovalChainVerdict,
} from "./approval.js";

export {
  createIdentityClaim,
  verifyIdentityClaim,
  IdentityRegistry,
} from "./identity.js";

export type { CreateClaimOptions } from "./identity.js";

export {
  safeWriteFile,
  safeWriteJson,
  safeWriteYaml,
  safeReadFile,
  validatePath,
  isSymlink,
  ensureDirectory,
  secureTempDir,
} from "./safe-io.js";

export {
  diffConstitutions,
  formatDiffText,
  formatDiffJson,
  isDriftingConstitution,
} from "./constitution-diff.js";

export {
  NullSink,
  LocalSQLiteSink,
  CloudHTTPSink,
  CompositeSink,
} from "./sinks/index.js";
export type { CloudHTTPSinkOptions } from "./sinks/index.js";

export { redactAttemptedField } from "./anomaly.js";

export { applyRedaction, makeRedactionMarker, stringifyPythonEquivalent } from "./redaction.js";
export type { RedactionConfig, RedactionMarker } from "./redaction.js";

export { patchChildProcess, unpatchChildProcess } from "./interceptors/index.js";
export type { PatchOptions } from "./interceptors/index.js";
export { evaluateCliAuthority, checkCliInvariants } from "./interceptors/cli-authority.js";

export { patchFetch, unpatchFetch } from "./interceptors/index.js";
export type { HttpPatchOptions } from "./interceptors/index.js";
export { evaluateApiAuthority, checkApiInvariants } from "./interceptors/api-authority.js";

export type {
  Constitution,
  Boundary,
  HaltCondition,
  TrustTiers,
  TrustedSources,
  ConstitutionSignature,
  Provenance,
  AgentIdentity,
  Invariant,
  EscalationTargetConfig,
  EscalationRule,
  AuthorityBoundaries,
  AuthorityDecision,
  AuthorityDecisionType,
  BoundaryType,
  Receipt,
  CheckResult,
  ReceiptSignature,
  Enforcement,
  ConstitutionRef,
  VerificationResult,
  VerifyReceiptOptions,
  Check,
  ReceiptQueryFilters,
  DriftStatus,
  CheckDriftDetail,
  AgentDriftSummary,
  DriftReport,
  BundleCheck,
  BundleVerificationResult,
  BundleProvenanceLinkage,
  BundleRuntimeSignatureVerification,
  BundleRevisionLinkage,
  BundleApprovalScope,
  BundleApproverAuthentication,
  BundleSharedKeyRole,
  BundleApprovalEvidence,
  CreateBundleOptions,
  EnforcementMode,
  SannaObserveOptions,
  SannaResult,
  TraceData,
  InvariantDefinition,
  ApprovalRequest,
  ApprovalSignature,
  ApprovalStatus,
  ApprovalVerificationResult,
  IdentityClaim,
  IdentityClaimType,
  ClaimVerificationResult,
  FailurePolicy,
  SinkResult,
  ReceiptSink,
  SafeWriteOptions,
  PathValidationResult,
  ContentMode,
  DiffResult,
  DiffEntry,
  DiffSection,
  CliPermissions,
  CliCommand,
  CliInvariant,
  CliAuthorityDecision,
  ApiPermissions,
  ApiEndpoint,
  ApiInvariant,
  ApiAuthorityDecision,
} from "./types.js";
