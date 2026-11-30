# @sanna-ai/core

TypeScript SDK for the [Sanna protocol](https://github.com/sanna-ai/sanna-protocol) — an open AI governance framework that enforces constitutional boundaries on AI agents through cryptographic receipts. Constitutions define what an agent can and cannot do; receipts provide tamper-evident proof that every action was evaluated against those rules.

Implements **Sanna Protocol v1.5**.

## Install

```bash
npm install @sanna-ai/core
```

Requires Node.js 22+ (native Ed25519 support).

## Quick Start

```typescript
import {
  loadConstitution,
  verifyConstitutionSignature,
  loadPublicKey,
  loadPrivateKey,
  evaluateAuthority,
  generateReceipt,
  signReceipt,
  verifyReceipt,
} from "@sanna-ai/core";

// 1. Load and verify a constitution
const constitution = loadConstitution("constitution.yaml");
const authorKey = loadPublicKey("author.pub");
const valid = verifyConstitutionSignature(constitution, authorKey);

// 2. Evaluate an action against the constitution
const decision = evaluateAuthority(
  "database.write",
  { table: "users", operation: "delete" },
  constitution,
);
// decision.type → "can_execute" | "cannot_execute" | "must_escalate"

// 3. Generate a receipt
const receipt = generateReceipt({
  correlation_id: "req-001",
  inputs: { query: "Delete user 42", context: "admin panel" },
  outputs: { response: "User deleted" },
  checks: [
    { check_id: "auth-check", passed: true, severity: "critical", evidence: null },
  ],
});

// 4. Sign the receipt
const privKey = loadPrivateKey("author.key");
signReceipt(receipt as unknown as Record<string, unknown>, privKey, "agent@example.com");

// 5. Verify a receipt
const result = verifyReceipt(receipt as unknown as Record<string, unknown>, authorKey);
// result.valid → true
// result.checks_performed → ["schema", "signature", "fingerprint", "content_hashes", ...]
```

## API Reference

### Hashing

- `canonicalize(obj)` — RFC 8785 JSON Canonicalization Scheme
- `hashBytes(data)` — SHA-256 of raw bytes (hex string)
- `hashContent(data, truncate?)` — SHA-256 with NFC + line-ending normalization
- `hashObj(obj)` — canonicalize then SHA-256
- `EMPTY_HASH` — SHA-256 of empty input

### Crypto

- `generateKeypair(label?)` — generate Ed25519 keypair
- `sign(data, privateKey)` — Ed25519 sign, returns base64 (throws for a non-Ed25519 key)
- `verify(data, signature, publicKey)` — Ed25519 verify (returns `false` for a non-Ed25519 key)
- `loadPrivateKey(path)` — load PKCS#8 PEM private key (throws unless it is Ed25519)
- `loadPublicKey(path)` — load SPKI PEM public key (throws unless it is Ed25519)
- `getKeyId(key)` — SHA-256 of raw 32-byte Ed25519 public key (throws for a non-Ed25519 key)

All Sanna signatures are Ed25519 only. Signing APIs (`signReceipt`, `signConstitution`,
`createIdentityClaim`, approvals) throw an actionable error for RSA/ECDSA/Ed448/X25519 keys before
deriving a `key_id` or stamping a scheme; verification APIs keep their boolean/result contracts and
report such keys as not verifying.
- `exportPrivateKeyPem(key)` — export private key as PEM string
- `exportPublicKeyPem(key)` — export public key as PEM string

### Constitution

- `loadConstitution(path)` — load and parse YAML constitution
- `parseConstitution(data)` — parse raw object to typed Constitution
- `validateConstitutionData(data)` — validate structure, returns error list
- `verifyConstitutionSignature(constitution, publicKey)` — verify Ed25519 signature (and that the stored `policy_hash` describes the signed content)
- `computeConstitutionHash(constitution)` — protocol `policy_hash` (policy core only, authored list order normalized; matches the Python SDK)
- `inspectConstitutionPolicyHash(constitution, publicKey)` — report whether the stored `policy_hash` is the protocol hash, a historical TS signable-form hash, missing, or unrecognized
- `computeFileContentHash(path)` — SHA-256 content hash of a file

### Authority Evaluator

- `evaluateAuthority(action, params, constitution)` — 4-tier policy cascade evaluation
- `normalizeAuthorityName(name)` — normalize action name per Appendix D

### Receipt

- `generateReceipt(params)` — create a complete receipt with hashes and fingerprints
- `signReceipt(receipt, privateKey, signedBy)` — Ed25519 sign a receipt
- `computeFingerprints(receipt)` — compute 16-hex and 64-hex fingerprints
- `computeFingerprintInput(receipt)` — compute the pipe-delimited fingerprint input: 21-field (checks_version >= 10, v1.5), 20-field (cv >= 9, v1.4), 16-field (cv >= 8, v1.3), or 14/12-field for older receipts
- `SPEC_VERSION` — protocol version (`"1.5"`)
- `CHECKS_VERSION` — checks schema version (`"10"`)
- `TOOL_VERSION` — package version string (`"1.5.1"`)

### Verifier

- `verifyReceipt(receipt, publicKey?)` — verify schema, signature, fingerprint, content hashes, status consistency, and timestamp

### Types

`Constitution`, `Boundary`, `HaltCondition`, `TrustTiers`, `TrustedSources`, `ConstitutionSignature`, `Provenance`, `AgentIdentity`, `Invariant`, `EscalationTargetConfig`, `EscalationRule`, `AuthorityBoundaries`, `AuthorityDecision`, `AuthorityDecisionType`, `BoundaryType`, `Receipt`, `CheckResult`, `ReceiptSignature`, `Enforcement`, `ConstitutionRef`, `VerificationResult`, `SannaKeypair`, `KeyObject`, `ReceiptParams`

## Cross-Language Compatibility

All hashing, fingerprinting, and signing operations are verified against golden fixtures from the [Sanna protocol spec](https://github.com/sanna-ai/sanna-protocol). Receipts generated by the [Python SDK](https://github.com/sanna-ai/sanna) verify correctly with this TypeScript SDK, and vice versa.

## Related

- [sanna-ai/sanna-protocol](https://github.com/sanna-ai/sanna-protocol) — Protocol specification, schemas, and test fixtures
- [sanna-ai/sanna](https://github.com/sanna-ai/sanna) — Python reference implementation

## License

AGPL-3.0 — see [LICENSE](../../LICENSE).
