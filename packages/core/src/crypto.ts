/**
 * Sanna Protocol — Crypto module
 *
 * Ed25519 signing/verification using Node.js native crypto.
 * ZERO external dependencies.
 *
 * Key format: PKCS#8 PEM (private), SubjectPublicKeyInfo PEM (public),
 * compatible with Python's `cryptography` library.
 *
 * See Sanna specification v1.0, Section 5.
 */

import { createHash, generateKeyPairSync, createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify, KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";

// SAN-537: sanitizeForSigning is the signing-prep-layer name for the float
// sanitization that normalizeFloats performs at the canonical-JSON-layer.
// Post-SAN-527 (normalizeFloats added to hashing.ts), the two functions are
// functionally equivalent; this alias unifies them under both names for
// backward-compatible call-site API + clear-intent in signing paths.
//
// Behavioral note: vs the three pre-SAN-537 inline implementations, this
// alias is MORE strict at two edges:
//   - -0 normalizes to 0 (was: returned -0 unchanged)
//   - BigInt throws TypeError (was: returned unchanged; broke at canonicalize)
// Both are correctness-positive; documented in the SAN-537 commit.
//
// Error-message wording: previously constitution.ts's sanitizeForSigning
// used "in signed content" qualifier (e.g., "Non-integer float in signed
// content: 1.5"). The unified normalizeFloats uses "in canonical JSON"
// wording. Behaviorally identical; minor text change for any caller
// parsing the error string for context.
export { normalizeFloats as sanitizeForSigning } from "./hashing.js";

export type { KeyObject } from "node:crypto";

// ── Key algorithm validation ─────────────────────────────────────────
//
// Every Sanna signature scheme (receipt_sig_v1, constitution_sig_v1/v2,
// approval and identity-claim signatures) is Pure Ed25519 (spec §5.1) and
// every key_id is SHA-256 of the raw 32-byte Ed25519 public key (§5.6).
// node:crypto will happily sign/verify with RSA, EC, Ed448 or DSA keys when
// the digest argument is null, and the SPKI-tail key_id derivation produces a
// plausible-looking id for any key, so the algorithm must be checked
// explicitly wherever key material is imported, used to sign, used to
// verify, or admitted into a trusted set.

/** Which half of an Ed25519 keypair a caller requires. */
export type Ed25519KeyKind = "private" | "public" | "any";

const KEYGEN_HINT =
  "Sanna signatures are Ed25519 only; generate an Ed25519 keypair with " +
  "`sanna keygen` (or `openssl genpkey -algorithm ed25519`) and configure that key instead.";

function describeKeyMaterial(key: unknown): string {
  if (!(key instanceof KeyObject)) {
    if (key === null || key === undefined) return String(key);
    return `a ${typeof key} value, not a KeyObject`;
  }
  if (key.type === "secret") return "a symmetric (secret) key";
  return `a ${key.type} key with algorithm '${key.asymmetricKeyType ?? "unknown"}'`;
}

/**
 * True when `key` is a node:crypto KeyObject holding an Ed25519 key of the
 * requested kind ("any" accepts either half, since a private key determines
 * its public key).
 */
export function isEd25519Key(key: unknown, kind: Ed25519KeyKind = "any"): key is KeyObject {
  if (!(key instanceof KeyObject)) return false;
  if (key.asymmetricKeyType !== "ed25519") return false;
  if (kind === "any") return key.type === "private" || key.type === "public";
  return key.type === kind;
}

/**
 * Describe why `key` is not acceptable as an Ed25519 key of `kind`, or
 * return null when it is. `role` names the key in the message
 * (e.g. "Receipt signing key", "Public key file /path/x.pub").
 */
export function describeEd25519KeyProblem(
  key: unknown,
  kind: Ed25519KeyKind = "any",
  role = "Key",
): string | null {
  if (isEd25519Key(key, kind)) return null;
  const wanted = kind === "any" ? "an Ed25519 key" : `an Ed25519 ${kind} key`;
  return `${role} must be ${wanted}, but it is ${describeKeyMaterial(key)}. ${KEYGEN_HINT}`;
}

/** Throw an Error with an actionable message unless `key` is an Ed25519 key of `kind`. */
export function assertEd25519Key(
  key: unknown,
  kind: Ed25519KeyKind = "any",
  role = "Key",
): asserts key is KeyObject {
  const problem = describeEd25519KeyProblem(key, kind, role);
  if (problem !== null) throw new Error(problem);
}

// ── Key generation ───────────────────────────────────────────────────

export interface SannaKeypair {
  privateKey: KeyObject;
  publicKey: KeyObject;
  keyId: string;
  label?: string;
}

/**
 * Generate a new Ed25519 keypair.
 * Returns KeyObjects in PKCS#8 / SPKI PEM-compatible format.
 */
export function generateKeypair(label?: string): SannaKeypair {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const keyId = getKeyId(publicKey);
  return { privateKey, publicKey, keyId, label };
}

// ── Signing ──────────────────────────────────────────────────────────

/**
 * Sign data with an Ed25519 private key.
 * Returns standard Base64 (RFC 4648) with padding.
 *
 * Throws if the key is not an Ed25519 private key: node:crypto would
 * otherwise produce an RSA/ECDSA/Ed448 signature that no Sanna verifier
 * accepts.
 */
export function sign(data: Buffer, privateKey: KeyObject): string {
  // Untyped callers may pass PEM/DER key material directly (node:crypto
  // accepts it); normalize so the algorithm can be checked.
  const key = privateKey instanceof KeyObject ? privateKey : createPrivateKey(privateKey);
  assertEd25519Key(key, "private", "Signing key");
  const sig = cryptoSign(null, data, key);
  return sig.toString("base64");
}

// RFC 4648 §4 standard alphabet in complete 4-character groups, with the
// required "=" padding and only at the end.
const STANDARD_PADDED_BASE64_RE =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/**
 * True iff `value` is spec §5.1 Base64 text: after removing only TAB, LF, CR
 * and SPACE it is non-empty standard-alphabet Base64 with correct padding.
 * Node's Base64 decoder is permissive (Base64url, missing padding, skipped
 * characters), so receipt intake checks this before decoding.
 */
export function isStandardPaddedBase64(value: string): boolean {
  const cleaned = value.replace(/[\t\n\r ]/g, "");
  return cleaned.length > 0 && STANDARD_PADDED_BASE64_RE.test(cleaned);
}

/**
 * Verify an Ed25519 signature.
 * `signature` is standard Base64 (RFC 4648).
 *
 * Returns false (never a non-Ed25519 verification) when the key is not an
 * Ed25519 key.
 */
export function verify(
  data: Buffer,
  signature: string,
  publicKey: KeyObject,
): boolean {
  const key = publicKey instanceof KeyObject ? publicKey : createPublicKey(publicKey);
  if (!isEd25519Key(key)) return false;
  // Strip whitespace per spec §5.1
  const cleaned = signature.replace(/[\t\n\r ]/g, "");
  const sigBuf = Buffer.from(cleaned, "base64");
  return cryptoVerify(null, data, key, sigBuf);
}

// ── Key loading ──────────────────────────────────────────────────────

/**
 * Load an Ed25519 private key from a PKCS#8 PEM file.
 * Throws if the file holds a key of any other algorithm.
 */
export function loadPrivateKey(path: string): KeyObject {
  const pem = readFileSync(path, "utf-8");
  const key = createPrivateKey({ key: pem, format: "pem", type: "pkcs8" });
  assertEd25519Key(key, "private", `Private key file '${path}'`);
  return key;
}

/**
 * Load an Ed25519 public key from a SubjectPublicKeyInfo PEM file.
 * Throws if the file holds a key of any other algorithm.
 */
export function loadPublicKey(path: string): KeyObject {
  const pem = readFileSync(path, "utf-8");
  const key = createPublicKey({ key: pem, format: "pem", type: "spki" });
  assertEd25519Key(key, "public", `Public key file '${path}'`);
  return key;
}

// ── Key identification ───────────────────────────────────────────────

/**
 * Compute the Sanna key_id: SHA-256 of the raw 32-byte Ed25519 public key.
 * NOT the DER/SPKI encoding — the raw key bytes only.
 *
 * Throws if the key is not an Ed25519 key: a key_id is only defined for
 * Ed25519 keys, and the SPKI-tail derivation below would otherwise yield an
 * id for unrelated key material (e.g. an X25519 key sharing the same 32
 * bytes).
 */
export function getKeyId(key: KeyObject): string {
  assertEd25519Key(key, "any", "Key");
  // Derive public key if a private key was passed
  const pub = key.type === "private" ? createPublicKey(key) : key;
  // Export as raw 32-byte Ed25519 public key
  const raw = pub.export({ type: "spki", format: "der" });
  // Ed25519 SPKI DER is 44 bytes: 12-byte header + 32-byte key
  // The raw key is the last 32 bytes
  const rawKey = raw.subarray(raw.length - 32);
  return createHash("sha256").update(rawKey).digest("hex");
}

// ── PEM export helpers ───────────────────────────────────────────────

/** Export private key as PKCS#8 PEM string. */
export function exportPrivateKeyPem(key: KeyObject): string {
  return key.export({ type: "pkcs8", format: "pem" }) as string;
}

/** Export public key as SubjectPublicKeyInfo PEM string. */
export function exportPublicKeyPem(key: KeyObject): string {
  return key.export({ type: "spki", format: "pem" }) as string;
}
