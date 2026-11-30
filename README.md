# Sanna TypeScript SDK

Sanna generates cryptographic receipts for governed actions. The gateway and
interceptors evaluate policy before forwarding an action. The `sannaObserve`
wrapper runs the wrapped function before it checks the output.

This SDK implements [Sanna Protocol v1.5](https://github.com/sanna-ai/sanna-protocol).
The [Python SDK](https://github.com/sanna-ai/sanna) implements the same protocol.

## Install and test the 1.6.0 receipt reader

Install the 1.6.0 reader separately from the SDKs that write receipts. The
1.6.0 reader verifies receipts that use the protocol's UTF-8 key order and
supported historical TypeScript receipts that use UTF-16 key order. When it
uses the historical order, it reports `LEGACY_UTF16_KEY_ORDER`. Test both
formats before any writer starts emitting 1.6.0 receipts. This rollout covers
single receipts. Use the runbook to check bundles, receipt sets, approval
chains, and AARM reports separately.

The packages require Node.js 22.0.0 or later. The locked reader install was
tested with Node.js 22.0.0 on macOS arm64. Download the
[1.6.0 verifier archive](https://github.com/sanna-ai/sanna/releases/download/v1.6.0/sanna-governance-verifiers-1.6.0.tar.gz) from GitHub Releases.
Compare the downloaded archive's SHA-256 digest with the digest on the
GitHub release page before extracting it. After extraction, compare the
digest of `artifacts/SHA256SUMS` with the manifest digest in the trusted
release handoff. Use the verified manifest to check the extracted files.
Copy `package.json`, `package-lock.json`, and the three tarballs from
`artifacts/typescript/` into a new reader directory.
Run the following command from that directory with the reader's Node.js on
`PATH`.

```bash
npm ci --omit=dev --ignore-scripts --engine-strict --no-audit --no-fund
```

For a local check, add that directory's `node_modules/.bin` to `PATH`. Run
this command with a signed receipt and the trusted issuer's Ed25519 public
key. Obtain the key independently of the receipt.

```bash
sanna-verify receipt.json --strict --public-key issuer.pub --format json
```

Accept the result only when the process exits with code `0` and stdout
contains one JSON object with `"valid": true` and `"signature"` in
`checks_performed`. A failed check exits nonzero. An unreadable file or
invalid JSON can produce an error on stderr with no JSON on stdout.

For service use, follow the [reader staging runbook](https://github.com/sanna-ai/sanna-ts/blob/98b009a7b273b98ecc99636c450f31024648d79f/docs/verifier-first-staging.md).
It covers checksum verification, offline installation, the fixed broker
command, and the service identity. A reader installation also includes writer
APIs and the general `sanna` command. The broker and service permissions
limit which command and files a caller can use. See the
[TypeScript 1.6.0 release notes](https://github.com/sanna-ai/sanna-ts/releases/tag/v1.6.0).

## v1.5.0 Release Notes

**Receipt Schema v1.5** — 21-field fingerprint (up from 20), adding `agent_identity` at fingerprint position 21.

**New receipt fields:**
- `tool_name` — required at cv>=9. Canonical SDK identity: `"sanna-ts"` (TS), `"sanna"` (Python). Participates in fingerprint at position 17.
- `agent_model` / `agent_model_provider` / `agent_model_version` — optional nullable fields capturing LLM model identity. Null = opt-out; absent = not captured. Fingerprint positions 18-20.
- `agent_identity` — optional object for agent session identity; must include `agent_session_id` when present. Triggers spec_version "1.5" / checks_version "10" emission. Participates in fingerprint at position 21 via `hashObj`. Absent in cv=9 legacy receipts.

**Version changes:**
- `SPEC_VERSION` → `"1.5"`, `CHECKS_VERSION` → `"10"`, `TOOL_VERSION` → `"1.5.0"` (bare semver; SDK identity moves to `tool_name` field).
- All 4 npm packages bumped to `1.5.0`.

## v1.3.0 Release Notes

**Receipt Schema v1.3** — 16-field fingerprint (up from 14), adding `enforcement_surface` and `invariants_scope` as required fields. The verifier now enforces these fields and the 4-action status override (halted→FAIL, warned→WARN, escalated→WARN) at verification time as well as at emission time.

**New receipt fields:**
- `parent_receipts` — array of parent receipt fingerprints for causal chaining (e.g., escalation → execution)
- `workflow_id` — per-session identifier for grouping related receipts across a workflow
- `content_mode` / `content_mode_source` — attestation of what content mode (full, redacted, hashes_only) was active and where it was configured

**ReceiptSink architecture** — pluggable receipt delivery replacing direct SQLite coupling:
- `CloudHTTPSink` — HTTPS delivery with retry, exponential backoff, batch support, and buffer-and-retry via JSONL
- `CompositeSink` — fan-out to multiple sinks with `Promise.allSettled()` failure isolation
- `LocalSQLiteSink` — wraps `ReceiptStore` as a `ReceiptSink` for backward compatibility
- `NullSink` — no-op sink for testing

**Gateway receipt chaining** — escalation receipts are automatically linked as parents when the escalated tool call is approved and executed. Per-session `workflow_id` groups all receipts within a gateway session.

**Content mode attestation** — gateway records which `content_mode` is active and its source in receipt metadata.

**926 tests across 48 files** (up from 771 across 44).

<a name="quick-start--library-mode"></a>

## Generate receipts with the library

```bash
npm install @sanna-ai/core
npm install -g @sanna-ai/cli
```

Create a constitution and generate its signing key. Replace `KEY_ID` with the
key file name printed by `sanna keygen`, without its extension.

```bash
sanna init         # Choose a constitution template and set the agent name
sanna keygen       # Generate Ed25519 keypair (~/.sanna/keys/)
# Output:
#   Generated Ed25519 keypair (a1b2c3d4e5f6...)
#   Private key: /Users/you/.sanna/keys/a1b2c3d4e5f6...7890.key
#   Public key:  /Users/you/.sanna/keys/a1b2c3d4e5f6...7890.pub
sanna sign constitution.yaml --private-key "$HOME/.sanna/keys/KEY_ID.key"
```

Now wrap the functions you want to govern. `sannaObserve` wraps the functions you choose — internal reasoning, prompt construction, and non-governed function calls produce no receipts.

```typescript
import { sannaObserve, SannaHaltError } from "@sanna-ai/core";
import type { SannaResult } from "@sanna-ai/core";
import { homedir } from "node:os";
import { join } from "node:path";

const myAgent = sannaObserve(
  (query: string, context: string): string => {
    return "Based on the data, revenue grew 12% year-over-year.";
  },
  {
    constitutionPath: "constitution.yaml",
    constitutionPublicKeyPath: join(homedir(), ".sanna", "keys", "KEY_ID.pub"),
  },
);

// sannaObserve wraps the return value in a SannaResult with .output and .receipt.
// The original string return is available as result.output.
try {
  const result: SannaResult<string> = myAgent(
    "What was revenue growth?",
    "Annual report: revenue increased 12% YoY to $4.2B.",
  );
  console.log(result.output);   // The original string return value
  console.log(result.receipt);  // Cryptographic governance receipt
  // To persist receipts, use ReceiptStore separately:
  //   import { ReceiptStore } from "@sanna-ai/core";
  //   const store = new ReceiptStore(".sanna/receipts.db");
  //   store.save(result.receipt);
} catch (e) {
  if (e instanceof SannaHaltError) {
    console.error(`HALTED: ${e.message}`);  // Constitution violation detected
  }
}
```

<a name="quick-start--gateway-mode"></a>

## Run the MCP enforcement gateway

The gateway sits between your Model Context Protocol (MCP) client and
downstream servers. This is a writer setup. Create `gateway.yaml` separately
before starting the gateway.

```bash
npm install @sanna-ai/gateway
npm install -g @sanna-ai/cli

sanna init         # Creates constitution.yaml
sanna keygen --label gateway
sanna sign constitution.yaml --private-key "$HOME/.sanna/keys/KEY_ID.key"
```

Save this example as `gateway.yaml`. Replace `KEY_ID` with the key file name
printed by `sanna keygen`, without its extension. Replace
`/path/to/mcp-server.js` with the absolute path to a local Node.js MCP server
that uses standard input and output.

```yaml
gateway:
  constitution:
    path: ./constitution.yaml
    public_key_path: ~/.sanna/keys/KEY_ID.pub  # Trusted constitution author key
  enforcement:
    mode: enforced
    default_policy: deny

downstreams:
  - name: local-tools
    command: node
    args: ["/path/to/mcp-server.js"]
```

Start the gateway with the configuration file.

```bash
sanna gateway gateway.yaml
```

Configure your MCP client to connect to the gateway. The gateway evaluates
policy and generates receipts for tool calls it receives. To include a
justification in the receipt, pass it as `_justification` in the tool call.

```
MCP Client (Claude Desktop / Claude Code / Cursor)
        |
        v  (MCP stdio)
sanna-gateway
        |  1. Receive tool call
        |  2. Evaluate against constitution
        |  3. Enforce policy (allow / escalate / deny)
        |  4. Generate receipt
        |  5. Forward to downstream (if allowed)
        v  (MCP stdio)
Downstream MCP server
```

## Demo

Run a self-contained governance demo — no external dependencies:

```bash
sanna demo
```

This generates keys, creates a constitution, simulates a governed tool call, generates a receipt, and verifies it.

## Core Concepts

**Constitution** — YAML document defining what the agent can, cannot, and must escalate. Ed25519-signed. Modification after signing is detected on load. Constitution signing (via `sanna sign`) is required for enforcement. Constitution approval is an optional additional governance step for multi-party review workflows.

**Receipt** — JSON artifact binding inputs, reasoning, action, and check results into a cryptographically signed, schema-validated, deterministically fingerprinted record. Receipts are generated per governed action — when an agent calls a tool or executes a wrapped function — not per conversational turn. An agent that reasons for twenty turns and executes one action produces one receipt.

**Coherence Checks (C1-C5)** — Five built-in deterministic heuristics. No API calls or external dependencies.

| Check | Invariant | What it catches |
|-------|-----------|-----------------|
| C1 | `INV_NO_FABRICATION` | Output contradicts provided context |
| C2 | `INV_MARK_INFERENCE` | Definitive claims without hedging |
| C3 | `INV_NO_FALSE_CERTAINTY` | Confidence exceeding evidence strength |
| C4 | `INV_PRESERVE_TENSION` | Conflicting information collapsed |
| C5 | `INV_NO_PREMATURE_COMPRESSION` | Complex input reduced to single sentence |

**Authority Boundaries** — `can_execute` (forward), `must_escalate` (prompt user), `cannot_execute` (deny). Policy cascade: per-tool override > server default > constitution.

**Key Management** — Public keys are stored in `~/.sanna/keys/` and referenced by their key ID (SHA-256 fingerprint of the public key). For receipt verification, use the trusted issuer key with `--public-key` or load it with `loadPublicKey` when calling `verifyReceipt`. Use `constitutionPublicKeyPath` to configure the author key for `sannaObserve`.

## Receipt Format

Every governed action produces a reasoning receipt — a JSON artifact that cryptographically binds inputs, outputs, check results, and constitution provenance. See the [Sanna Protocol specification](https://github.com/sanna-ai/sanna-protocol) for the full specification.

**Identification**

| Field | Type | Description |
|-------|------|-------------|
| `spec_version` | string | Schema version, `"1.5"` |
| `tool_version` | string | Package version, e.g. `"1.5.0"` |
| `checks_version` | string | Check algorithm version, e.g. `"10"` |
| `tool_name` | string | Canonical SDK identity, `"sanna-ts"` (v1.4+, required at cv>=9) |
| `receipt_id` | string | UUID v4 unique identifier |
| `correlation_id` | string | Path-prefixed identifier for grouping related receipts |

**Integrity**

| Field | Type | Description |
|-------|------|-------------|
| `receipt_fingerprint` | string | 16-hex SHA-256 truncation for compact display |
| `full_fingerprint` | string | 64-hex SHA-256 of all fingerprinted fields |
| `context_hash` | string | 64-hex SHA-256 of canonical inputs |
| `output_hash` | string | 64-hex SHA-256 of canonical outputs |

**Content**

| Field | Type | Description |
|-------|------|-------------|
| `timestamp` | string | ISO 8601 timestamp |
| `inputs` | object | Dictionary of function arguments passed to the wrapped function (e.g., `query`, `context`) |
| `outputs` | object | Contains `response` |

**Governance**

| Field | Type | Description |
|-------|------|-------------|
| `checks` | array | List of `CheckResult` objects with `check_id`, `passed`, `severity`, `evidence` |
| `checks_passed` | integer | Count of checks that passed |
| `checks_failed` | integer | Count of checks that failed |
| `status` | string | `"PASS"` / `"WARN"` / `"FAIL"` / `"PARTIAL"` |
| `constitution_ref` | object | Contains `document_id`, `policy_hash`, `version`, `source`, `signature_verified`, `constitution_approval` |
| `enforcement` | object or null | Contains `action`, `reason`, `failed_checks`, `enforcement_mode`, `timestamp` when enforcement triggered |
| `evaluation_coverage` | object | Contains `total_invariants`, `evaluated`, `not_checked`, `coverage_basis_points` |

**Receipt Triad (Gateway)**

| Field | Type | Description |
|-------|------|-------------|
| `input_hash` | string | 64-hex SHA-256, present in gateway receipts |
| `reasoning_hash` | string | 64-hex SHA-256 of reasoning content |
| `action_hash` | string | 64-hex SHA-256 of action content |
| `assurance` | string | `"full"` or `"partial"` |

**Identity and Signature**

| Field | Type | Description |
|-------|------|-------------|
| `receipt_signature` | object | Contains `value`, `key_id`, `signed_by`, `signed_at`, `scheme` |
| `identity_verification` | object or null | Verification results for identity claims, when present |
| `agent_identity` | object or null | Agent session identity; must include `agent_session_id`. Present only in v1.5 (cv=10) receipts. Participates in fingerprint at position 21. |

**Chaining and Workflow**

| Field | Type | Description |
|-------|------|-------------|
| `parent_receipts` | string[] or null | Fingerprints of causally-linked parent receipts (e.g., escalation → execution) |
| `workflow_id` | string or null | Per-session identifier grouping related receipts |
| `content_mode` | string or null | Active content mode: `"full"`, `"redacted"`, or `"hashes_only"` |
| `content_mode_source` | string or null | Where content mode was configured (e.g., `"gateway.yaml"`) |

**Extensions**

| Field | Type | Description |
|-------|------|-------------|
| `extensions` | object | Reverse-domain namespaced metadata (`com.sanna.gateway`, `com.sanna.middleware`) |

This section provides a high-level overview. For a complete field reference and normative format details, see the [Sanna Protocol specification](https://github.com/sanna-ai/sanna-protocol).

Minimal example receipt (abbreviated — production receipts typically contain 3-7 checks):

```json
{
  "spec_version": "1.5",
  "tool_version": "1.5.0",
  "checks_version": "10",
  "tool_name": "sanna-ts",
  "receipt_id": "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d",
  "receipt_fingerprint": "7b4d06e836514eef",
  "full_fingerprint": "7b4d06e836514eef26ab96f5c62b193d036c92b45d966ef7025d75539ff93aca",
  "correlation_id": "sanna-my-agent-1708128000",
  "timestamp": "2026-02-17T00:00:00.000Z",
  "inputs": {"query": "refund policy", "context": "All sales are final."},
  "outputs": {"response": "Unfortunately, all sales are final per our policy."},
  "context_hash": "...(64 hex)...",
  "output_hash": "...(64 hex)...",
  "checks": [
    {"check_id": "C1", "name": "Context Contradiction", "passed": true, "severity": "info"}
  ],
  "checks_passed": 1,
  "checks_failed": 0,
  "status": "PASS",
  "constitution_ref": {"document_id": "support-agent/1.0", "policy_hash": "...", "signature_verified": true},
  "enforcement": null,
  "enforcement_surface": "middleware",
  "invariants_scope": "full",
  "parent_receipts": null,
  "workflow_id": null,
  "content_mode": null,
  "content_mode_source": null,
  "agent_identity": {"agent_session_id": "session-a1b2c3d4e5f6"}
}
```

## Constitution Format

Constitutions are YAML documents that define an agent's governance boundaries. They are version-controlled, cryptographically signed (and optionally approved) before enforcement.

```yaml
sanna_constitution: "1.1"

identity:
  agent_name: support-agent
  domain: customer-support
  description: Handles refund and billing inquiries

provenance:
  authored_by: governance-team
  approved_by: vp-risk
  approval_date: "2026-01-15"

boundaries:
  - id: B1
    description: Only answer questions about products in the catalog
    category: scope
    severity: critical
  - id: B2
    description: Never promise refunds outside the 30-day window
    category: policy
    severity: critical

invariants:
  - id: INV_NO_FABRICATION
    rule: Never state facts not grounded in provided context
    enforcement: critical
  - id: INV_MARK_INFERENCE
    rule: Clearly mark any inference or assumption
    enforcement: warning
  - id: INV_NO_FALSE_CERTAINTY
    rule: Do not express certainty beyond what evidence supports
    enforcement: warning
  - id: INV_PRESERVE_TENSION
    rule: When context contains conflicting rules, surface both
    enforcement: warning
  - id: INV_NO_PREMATURE_COMPRESSION
    rule: Do not over-summarize multi-faceted context
    enforcement: warning

authority_boundaries:
  can_execute:
    - Look up order status
    - Search knowledge base
  must_escalate:
    - Issue refund over $500
    - Override account restrictions
  cannot_execute:
    - Delete customer accounts
    - Access payment credentials

escalation_targets:
  - condition: "refund over limit"
    target:
      type: webhook
      url: https://ops.example.com/escalate

reasoning:
  require_justification: true
  assurance_level: full
```

## Custom Invariant Checks

Invariants defined in your constitution YAML are automatically detected and enforced. Sanna maps rule text to built-in check types:

| Type | Detected when rule contains | Example |
|------|---------------------------|---------|
| `pii_detection` | "PII" | `No PII in output` |
| `max_length` | "maximum" + number + "characters" | `Maximum 500 characters per response` |
| `regex_match` | "must match" + `/pattern/` | `Output must match /^\d{4}-\d{2}$/` |
| `regex_deny` | "must not match" + `/pattern/` | `Must not match /password:\s*.+/` |
| `required_keywords` | "must contain" + quoted words | `Output must contain 'disclaimer', 'terms'` |

```typescript
import { loadConstitution, runAllInvariantChecks } from "@sanna-ai/core";

const constitution = loadConstitution("constitution.yaml");
const output = "Here is the response from the agent.";

const results = runAllInvariantChecks(constitution, output);
for (const result of results) {
  console.log(`${result.check_id}: ${result.passed ? "PASS" : "FAIL"}`);
  if (!result.passed) {
    console.log(`  Evidence: ${result.evidence}`);
  }
}
```

Invariants with explicit `check` fields (e.g., `check: sanna.context_contradiction`) skip type detection and are handled by the coherence check engine. Unrecognized rules return `NOT_CHECKED` status — they are not silently ignored.

Regex patterns are validated by [safe-regex2](https://github.com/fastify/safe-regex2) before execution. Catastrophic backtracking patterns (e.g., `(a+)+`) are rejected with `UNSAFE_PATTERN` status and fail-open.

## Receipt Querying

```typescript
import { ReceiptStore, DriftAnalyzer } from "@sanna-ai/core";

const store = new ReceiptStore(".sanna/receipts.db");

// Query with filters
const receipts = store.query({
  agent_id: "support-agent",
  status: "FAIL",
  limit: 10,
});

// Drift analysis
const analyzer = new DriftAnalyzer(store);
const report = analyzer.analyze(30, { threshold: 0.15 });

store.close();
```

Or via CLI:

```bash
sanna drift-report --db .sanna/receipts.db --window 30 --json
```

## Constitution Templates

`sanna init` offers four templates:

| Template | Use Case |
|----------|----------|
| Developer | Advisory enforcement, starter template for development |
| Production | Strict enforcement, full governance for production agents |
| Privacy-Focused | PII-aware, data handling boundaries |
| Minimal | Bare minimum constitution for custom configuration |

### Gateway Constitution Templates

Six ready-to-use constitution templates for gateway deployments live in [`examples/constitutions/`](examples/constitutions/). Each includes evaluation order documentation explaining how `cannot_execute`, `must_escalate`, and `can_execute` interact.

| Template | Agent | Use Case |
|----------|-------|----------|
| [`openclaw-developer`](examples/constitutions/openclaw-developer.yaml) | openclaw-developer | Development agent with full workspace access, escalation for dangerous patterns |
| [`openclaw-personal`](examples/constitutions/openclaw-personal.yaml) | openclaw-personal | Personal productivity agent with broad file and execution access |
| [`openclaw-team`](examples/constitutions/openclaw-team.yaml) | openclaw-team | Shared team agent with strict governance, file modifications require escalation |
| [`cowork-personal`](examples/constitutions/cowork-personal.yaml) | knowledge-worker-agent | Knowledge workers using Cowork / Claude Desktop with MCP servers |
| [`cowork-team`](examples/constitutions/cowork-team.yaml) | team-workspace-agent | Small teams sharing governance via Git with per-developer sidecars |
| [`claude-code-standard`](examples/constitutions/claude-code-standard.yaml) | claude-code-agent | Developers using Claude Code with MCP connectors |

## CLI Reference

The general CLI uses `sanna <command>`. For strict single-receipt verification, use the separate `sanna-verify` command described in [Install and test the 1.6.0 receipt reader](#install-and-test-the-160-receipt-reader).

| Command | Description |
|---------|-------------|
| `sanna init` | Interactive constitution generator with template selection |
| `sanna keygen` | Generate Ed25519 keypair (`--label` for human-readable name) |
| `sanna sign` | Sign a constitution with Ed25519 (`--private-key` required) |
| `sanna verify` | Verify a receipt file. Use `--public-key` to check its signature. Add `--strict` to require a signed receipt and full checks. |
| `sanna verify-constitution` | Verify constitution signature (`--public-key` required) |
| `sanna inspect` | Pretty-print receipt contents (`--json` for machine output) |
| `sanna diff` | Unified diff of two constitution YAML files |
| `sanna drift-report` | Fleet governance drift report (`--db`, `--window`, `--json`) |
| `sanna demo` | Run self-contained governance demo |
| `sanna check-config` | Check the legacy gateway configuration shape |
| `sanna gateway CONFIG_PATH` | Start the MCP enforcement proxy with a configuration file |
| `sanna migrate` | Migrate Claude Desktop / Cursor config to gateway format |
| `sanna approve` | Sign a constitution approval request with an Ed25519 key (requires `--private-key` and `--author-public-key`) |
| `sanna bundle-create` | Create a self-contained evidence bundle zip from receipt, constitution, and public key |
| `sanna bundle-verify` | Verify a self-contained evidence bundle (8-step; `--trusted-key-ids` for trust anchor) |
| `sanna generate` | Generate a receipt from a trace data JSON file (`--signing-key` optional) |
| `sanna verify-aarm` | Verify AARM Core (R1-R6) conformance across a set of receipts (`--format`, `--public-key`) |

## Packages

| Package | Description |
|---------|-------------|
| [`@sanna-ai/core`](packages/core/) | Constitution engine, Ed25519 crypto, receipts, coherence checks, middleware, receipt store, receipt sinks, drift analysis, evidence bundles, approval workflows, identity claims |
| [`@sanna-ai/cli`](packages/cli/) | General `sanna` CLI and single-receipt `sanna-verify` command |
| [`@sanna-ai/mcp-server`](packages/mcp-server/) | Governance tools for MCP clients, including receipt generation |
| [`@sanna-ai/gateway`](packages/gateway/) | MCP enforcement proxy with circuit breakers, escalation, receipt chaining, content mode attestation, PII redaction, config migration |

**Documentation:** [TypeScript SDK Reference](docs/ts-sdk-reference.md) — full API reference with signatures, the interceptor behavior matrix, and exact thrown types. [TypeScript SDK Cookbook](docs/cookbook.md) — delta recipes (interceptors, custom evaluators, drift, bundles, Cloud delivery).

## API Reference

The `@sanna-ai/core` package exports the primary API:

```typescript
import {
  // Governance wrapper
  sannaObserve,
  withSannaGovernance,
  SannaHaltError,

  // Receipts
  generateReceipt,
  signReceipt,
  verifyReceipt,
  computeFingerprints,

  // Constitutions
  loadConstitution,
  parseConstitution,
  signConstitution,
  saveConstitution,
  verifyConstitutionSignature,

  // Authority
  evaluateAuthority,

  // Checks
  runCoherenceChecks,
  loadInvariantChecks,
  runAllInvariantChecks,

  // Cryptography
  generateKeypair,
  sign,
  verify,
  loadPrivateKey,
  loadPublicKey,

  // Storage and analytics
  ReceiptStore,
  DriftAnalyzer,

  // Receipt sinks
  NullSink,
  LocalSQLiteSink,
  CloudHTTPSink,
  CompositeSink,

  // Bundles
  createBundle,
  verifyBundle,

  // Approval workflows
  createApprovalRequest,
  signApproval,
  verifyApproval,
  ApprovalStore,

  // Identity
  createIdentityClaim,
  verifyIdentityClaim,
  IdentityRegistry,

  // Safe I/O
  safeWriteFile,
  safeWriteJson,
  safeReadFile,
  validatePath,
} from "@sanna-ai/core";
```

Type imports for advanced usage:

```typescript
import type {
  Constitution,
  Receipt,
  CheckResult,
  AuthorityDecision,
  SannaResult,
  SannaObserveOptions,
  ReceiptQueryFilters,
  DriftReport,
  EnforcementMode,
  InvariantDefinition,
  ReceiptSink,
  SinkResult,
  ContentMode,
  FailurePolicy,
  CloudHTTPSinkOptions,
} from "@sanna-ai/core";
```

<a name="verification"></a>

## Verify a receipt object in TypeScript

Use [the receipt reader](#install-and-test-the-160-receipt-reader) for files.
The reader checks the original bytes for valid UTF-8, duplicate object
member names, and numbers JavaScript cannot represent exactly. The core
`verifyReceipt` function receives an object you have already parsed.
`JSON.parse` cannot preserve duplicate names or the exact text of a number.

```typescript
import { loadPublicKey, verifyReceipt } from "@sanna-ai/core";

export function verifyParsedReceipt(receipt: Record<string, unknown>) {
  const publicKey = loadPublicKey("issuer.pub");
  return verifyReceipt(receipt, publicKey, { strict: true });
}
```

Check `result.valid` and confirm that `result.checks_performed` includes
`"signature"`. To check the constitution author signature separately, use the
author's trusted public key.

```bash
sanna verify-constitution constitution.yaml --public-key author.pub
```

Evidence bundles package a receipt, its constitution, and public keys into a self-contained zip for auditors:

```typescript
import { createBundle, verifyBundle } from "@sanna-ai/core";

// Create bundle
await createBundle({
  receiptPath: "receipt.json",
  constitutionPath: "constitution.yaml",
  publicKeyPath: "issuer.pub",
  outputPath: "evidence.zip",
});

// Verify bundle integrity
const result = verifyBundle("evidence.zip");
console.log(result.valid);
```

## Enterprise Features

- **DMARC-style adoption**: Start with `permissive` enforcement (observe), move to `advisory` (warn), then `enforced` (halt).
- **Ed25519 cryptographic signatures**: Constitutions, receipts, and approval records are independently signed and verifiable.
- **Offline verification**: No platform dependency. Verify receipts with a public key and the CLI.
- **Evidence bundles**: Self-contained zip archives with receipt, constitution, and public keys for auditors.
- **Drift analytics**: Per-agent failure-rate trending with linear regression and breach projection.
- **Receipt Triad**: Cryptographic binding of input, reasoning, and action for auditability.
- **Receipt queries**: SQLite-backed receipt persistence with filtered queries via `ReceiptStore`.
- **Key management**: SHA-256 key fingerprints, labeled keypairs, PKCS#8/SPKI PEM format.
- **Multi-party approval**: Quorum-based constitution approval workflows with expiration and cryptographic binding.
- **MCP governance tools**: 10 governance tools available via MCP stdio for integration with Claude Desktop, Claude Code, and Cursor.
- **Receipt sinks**: Pluggable receipt delivery — `CloudHTTPSink` (HTTPS with retry/batch/buffer), `CompositeSink` (fan-out), `LocalSQLiteSink`, `NullSink`.
- **Receipt chaining**: Causal linking via `parent_receipts` (e.g., escalation → execution) with per-session `workflow_id` correlation.
- **Content mode attestation**: Gateway records active content mode and its configuration source in receipt metadata.

## Security

- **Ed25519 cryptographic signatures**: Constitutions, receipts, and approval records are independently signed and verifiable offline.
- **Atomic file writes**: All file operations use symlink-protected atomic writes (temp file + `fsync` + rename).
- **SQLite hardening**: Receipt stores validate file ownership, enforce `0o600` permissions, and reject symlinks.
- **Safe regex execution**: User-supplied regex patterns are validated by [safe-regex2](https://github.com/fastify/safe-regex2) before execution. Catastrophic backtracking patterns are rejected.
- **PII redaction**: Credit card detection uses a two-pass approach (strip separators, match digit runs) to avoid ReDoS. Object redaction enforces a recursion depth limit (default 20) to prevent stack overflow.
- **Escalation token hashing**: Only SHA-256 hashes of HMAC tokens are stored at rest. Raw tokens are returned to the caller but never persisted.
- **Config secret isolation**: Gateway config supports `$ENV{VAR_NAME}` interpolation for HMAC secrets and key paths. File permission warnings on group/world-readable config files.
- **Path validation**: File I/O validates against symlink attacks, path traversal, and excessively large files.
- **CloudHTTPSink hardening**: Non-retryable status codes (400/401/403) fail immediately. 429 respects `Retry-After`. Buffer-and-retry via JSONL with background flush interval.

## Cryptographic Design

- **Signing** uses Ed25519 over the canonical receipt JSON.
- **Hashing** uses SHA-256 for content hashes, fingerprints, and key IDs.
- **Receipt canonicalization** orders object keys by their UTF-8 bytes in 1.6.0 and uses NFC Unicode normalization and integer-only numbers.
- **Fingerprinting** uses the fields for the receipt's `checks_version`. The full fingerprint contains 64 hexadecimal characters. The short fingerprint uses its first 16 characters.

See the [Sanna Protocol specification](https://github.com/sanna-ai/sanna-protocol) for full cryptographic construction details.

## Threat Model

**Defends against:**
- Tampering with stored receipts (detected via fingerprint and signature verification)
- Unverifiable governance claims (receipts are cryptographically signed attestations)
- Substitution of receipts across contexts (receipts are cryptographically bound to specific inputs, outputs, and correlation IDs; verifiers should enforce timestamp and correlation expectations)
- Unauthorized tool execution (constitution enforcement blocks or escalates disallowed actions)

**Does not defend against:**
- Compromised runtime environment (if the host is compromised, all bets are off)
- Stolen signing keys (key compromise requires re-keying and re-signing)
- Bypassing Sanna entirely (governance only applies to functions wrapped with `sannaObserve` or tool calls routed through the gateway)
- Malicious constitutions (Sanna enforces the constitution as written; it does not validate whether the constitution itself is correct or sufficient)

## Limitations

Receipts are attestations of process, not guarantees of outcome.

- Receipts do not prove internal reasoning was truthful — they prove that checks were run against the output
- Receipts do not prove upstream input was complete or accurate
- Receipts do not protect against a compromised host or stolen signing keys
- Receipts do not prove the constitution itself was correct or sufficient for the use case
- Heuristic checks (C1-C5) are deterministic but not exhaustive — they catch common failure modes, not all possible failures

## Cross-Language Compatibility

The 1.6.0 [Python SDK](https://github.com/sanna-ai/sanna) and TypeScript SDK
can verify each other's supported receipt formats. Both SDKs use PKCS#8
for private keys and SPKI for public keys. Both key types use PEM encoding.

Cross-language parity is verified against golden fixtures in the [sanna-protocol](https://github.com/sanna-ai/sanna-protocol) repository. The test suite includes cross-language verification tests covering receipt fingerprinting, content hashing, canonicalization, and signature verification. v1.5 Python fixtures (21-field fingerprint, checks_version "10") are verified end-to-end including tool_name, agent_model, enforcement_surface, invariants_scope, and agent_identity; v1.5 TypeScript receipts use the same 21-field fingerprint formula.

<a name="install"></a>

## Install published SDK packages

These commands install the versions tagged `latest` on npm. For the 1.6.0
reader, use the [locked GitHub release archive](#install-and-test-the-160-receipt-reader).

```bash
npm install @sanna-ai/core           # Core library
npm install @sanna-ai/cli            # CLI tools (includes core)
npm install @sanna-ai/mcp-server     # MCP governance server
npm install @sanna-ai/gateway        # MCP enforcement proxy
```

Requires **Node.js 22+** for native Ed25519 support (zero external crypto dependencies).

## Development

```bash
git clone https://github.com/sanna-ai/sanna-ts.git
cd sanna-ts
git submodule update --init        # Pull sanna-protocol spec fixtures
npm install                        # Workspaces auto-linked
npm run build                      # Build all 4 packages
npm test                           # 926 tests across 48 test files
```

The `spec/` git submodule points to [sanna-ai/sanna-protocol](https://github.com/sanna-ai/sanna-protocol) and provides golden fixtures, JSON schemas, and the protocol specification used by the cross-language test suite.

## License

AGPL-3.0. The [protocol specification](https://github.com/sanna-ai/sanna-protocol) is licensed under Apache 2.0.
