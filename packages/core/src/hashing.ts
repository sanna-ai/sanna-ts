/**
 * Sanna Protocol — Hashing module
 *
 * Implements canonical JSON serialization (RFC 8785 / JCS) and
 * SHA-256 hashing per the Sanna specification v1.0, Section 3.
 */

import { createHash } from "node:crypto";
// canonicalize ships CJS — cast through unknown for Node16 module compat.
import canonicalize_ from "canonicalize";
const jcs = canonicalize_ as unknown as (input: unknown) => string | undefined;

// ── Constants ────────────────────────────────────────────────────────

/** SHA-256 of zero bytes — the "empty" sentinel used for absent fields. */
export const EMPTY_HASH =
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

// ── Canonicalization ─────────────────────────────────────────────────

/**
 * Reject non-integer floats; coerce integer-valued floats to int (spec section 3.2).
 *
 * Mirrors Python's sanna.hashing.normalize_floats. Applied recursively to nested
 * arrays + objects. Booleans pass through unchanged (JS booleans are not Numbers,
 * unlike Python where bool is a subclass of int). BigInt is rejected explicitly
 * (JS-specific type; Sanna receipts use the Number type only).
 *
 * - Integer-valued numbers (1.0, 71.0) -> int equivalents (1, 71). In JS, 1.0
 *   and 1 are the same Number; preserved as-is.
 * - Negative zero (-0) -> 0
 * - NaN -> throw TypeError("NaN is not allowed in canonical JSON")
 * - Infinity / -Infinity -> throw TypeError("Infinity is not allowed...")
 * - Non-integer floats (1.5, 3.14) -> throw TypeError
 * - BigInt (123n) -> throw TypeError (Sanna receipts use Number, not BigInt)
 *
 * Cross-SDK byte parity (spec section 3.2): conforming implementations MUST reject
 * any JSON value that is a floating-point number in signing and hashing contexts.
 * canonicalize is a hashing context.
 */
export function normalizeFloats(obj: unknown): unknown {
  if (typeof obj === "boolean") return obj;  // pass through; JS boolean is not Number
  if (typeof obj === "bigint") {
    throw new TypeError(
      `BigInt not allowed in canonical JSON (Sanna receipts use Number type only): ${obj}n`,
    );
  }
  if (typeof obj === "number") {
    if (!Number.isFinite(obj)) {
      if (Number.isNaN(obj)) {
        throw new TypeError("NaN is not allowed in canonical JSON");
      }
      throw new TypeError(`Infinity is not allowed in canonical JSON: ${obj}`);
    }
    if (Object.is(obj, -0)) {
      return 0;  // -0 -> 0 (matches Python normalize_floats)
    }
    if (Number.isInteger(obj)) {
      return obj;  // JS already represents 1.0 and 1 as the same Number; preserve
    }
    throw new TypeError(
      `Non-integer float not allowed in canonical JSON: ${obj}`,
    );
  }
  if (Array.isArray(obj)) {
    return obj.map((v) => normalizeFloats(v));
  }
  if (obj !== null && typeof obj === "object") {
    // Object.fromEntries makes __proto__ an own data property instead of
    // hitting the prototype setter (bracket assignment silently drops it).
    return Object.fromEntries(
      Object.entries(obj).map(([k, v]) => [k, normalizeFloats(v)]),
    );
  }
  return obj;  // null, string, undefined pass through
}

/**
 * RFC 8785 JSON Canonicalization Scheme.
 * Returns a deterministic JSON string with sorted keys and no whitespace.
 * Rejects non-integer floats per spec section 3.2.
 */
export function canonicalize(obj: unknown): string {
  // Property names are ordered by UTF-16 code units (Array#sort). Receipt
  // evidence must use canonicalizeReceipt (spec §3.1 UTF-8 order) instead.
  const normalized = normalizeFloats(obj);
  const result = jcs(normalized);
  if (result === undefined) {
    throw new Error("canonicalize: input is not JSON-serializable");
  }
  return result;
}

// ── Receipt canonicalization profiles ────────────────────────────────
//
// Receipt evidence (context_hash, output_hash, every hash_obj fingerprint
// component, and the receipt_sig_v1 signing bytes) uses Sanna Canonical JSON
// (spec §3.1): object property names sorted by the byte order of their UTF-8
// encoding -- identical to Python's `sort_keys=True` (code point order).
//
// `canonicalize` above delegates to the `canonicalize` package, which sorts
// with Array#sort, i.e. by UTF-16 code units. The two orders differ only when
// one key reaches a supplementary-plane character (surrogate pair) at the
// same position where another key has a BMP character in U+E000..U+FFFF.
// Receipts written by earlier TypeScript releases used that UTF-16 order; it
// is kept here, unchanged, solely so verifiers can check those historical
// receipts, and so signReceipt can re-sign one whose existing evidence
// requires it (see receipt.ts signingProfileFor). New receipts are always
// written with RECEIPT_CANONICAL_PROFILE.
//
// `canonicalize` / `hashObj` themselves are unchanged: constitutions,
// approvals, identity claims and other non-receipt artifacts keep their
// existing bytes.

/**
 * Canonical JSON profile for receipt evidence.
 * - "utf8_key_order": spec §3.1 (written by this SDK and by Python).
 * - "legacy_utf16_key_order": historical TypeScript receipts; never used to
 *   write new receipt content.
 */
export type ReceiptCanonicalProfile = "utf8_key_order" | "legacy_utf16_key_order";

/** The profile every new receipt is written with (spec §3.1). */
export const RECEIPT_CANONICAL_PROFILE: ReceiptCanonicalProfile = "utf8_key_order";

/** Profile of historical TypeScript receipts (never used to write new receipt content). */
export const LEGACY_RECEIPT_CANONICAL_PROFILE: ReceiptCanonicalProfile = "legacy_utf16_key_order";

// A property name is valid Unicode when it has no unpaired surrogate; only
// then is its UTF-8 encoding (and so its §3.1 position) defined.
const LONE_SURROGATE_RE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

function assertValidPropertyName(key: string): void {
  if (LONE_SURROGATE_RE.test(key)) {
    throw new TypeError(
      `canonical JSON property name is not valid Unicode (unpaired surrogate): ${JSON.stringify(key)}`,
    );
  }
}

/** Sort property names by the byte order of their UTF-8 encodings (spec §3.1). */
function sortKeysUtf8(keys: string[]): string[] {
  for (const k of keys) assertValidPropertyName(k);
  return keys
    .map((k) => ({ k, b: Buffer.from(k, "utf-8") }))
    .sort((x, y) => Buffer.compare(x.b, y.b))
    .map((e) => e.k);
}

// Serializer for already-normalized values (normalizeFloats output). Mirrors
// the `canonicalize` package for every supported JSON value -- scalars via
// JSON.stringify, undefined array slots as null, undefined object members
// omitted, arrays in order -- and differs only in property-name order.
function serializeUtf8KeyOrder(value: unknown, seen: Set<object>): string | undefined {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (seen.has(value)) {
    throw new Error("Circular reference detected");
  }
  seen.add(value);
  let out: string;
  if (Array.isArray(value)) {
    const items = value.map((v) =>
      v === undefined || typeof v === "symbol" ? "null" : serializeUtf8KeyOrder(v, seen),
    );
    out = `[${items.join(",")}]`;
  } else {
    const obj = value as Record<string, unknown>;
    const parts: string[] = [];
    for (const key of sortKeysUtf8(Object.keys(obj))) {
      const v = obj[key];
      if (v === undefined || typeof v === "symbol") continue;
      parts.push(`${JSON.stringify(key)}:${serializeUtf8KeyOrder(v, seen)}`);
    }
    out = `{${parts.join(",")}}`;
  }
  seen.delete(value);
  return out;
}

/**
 * Canonical JSON of receipt content under `profile` (default: spec §3.1
 * UTF-8 key order). Floats are rejected / normalized exactly as in
 * `canonicalize`. Under the §3.1 profile a property name containing an
 * unpaired surrogate is rejected (its UTF-8 order is undefined).
 */
export function canonicalizeReceipt(
  obj: unknown,
  profile: ReceiptCanonicalProfile = RECEIPT_CANONICAL_PROFILE,
): string {
  if (profile === LEGACY_RECEIPT_CANONICAL_PROFILE) return canonicalize(obj);
  if (profile !== RECEIPT_CANONICAL_PROFILE) {
    throw new Error(`Unknown receipt canonical profile: ${String(profile)}`);
  }
  const result = serializeUtf8KeyOrder(normalizeFloats(obj), new Set());
  if (result === undefined) {
    throw new Error("canonicalize: input is not JSON-serializable");
  }
  return result;
}

/**
 * Reject numbers outside -(2^53 - 1)..2^53 - 1 in receipt content.
 *
 * Integers beyond that range are not exact in a JS Number (JSON.parse has
 * already rounded them) and JSON.stringify writes |n| >= 1e21 as "1e+21",
 * so the Python SDK would hash different bytes. Receipt writers
 * (generateReceipt, signReceipt) call this before hashing, signing or
 * returning; the verifier does not, so existing receipts verify as before.
 * NaN, Infinity, in-range non-integers and BigInt keep their normalizeFloats
 * errors.
 */
export function assertReceiptIntegersInteroperable(value: unknown, path = "$"): void {
  if (typeof value === "number") {
    if (Number.isFinite(value) && Math.abs(value) > Number.MAX_SAFE_INTEGER) {
      throw new RangeError(
        `Number ${value} at ${path} is outside the interoperable receipt integer ` +
          "range -(2^53 - 1)..2^53 - 1. Store it as a string.",
      );
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((v, i) => assertReceiptIntegersInteroperable(v, `${path}[${i}]`));
  } else if (value !== null && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      assertReceiptIntegersInteroperable(v, `${path}.${k}`);
    }
  }
}

/** SHA-256 hex of `canonicalizeReceipt(obj, profile)` -- receipt `hash_obj`. */
export function hashReceiptObj(
  obj: unknown,
  profile: ReceiptCanonicalProfile = RECEIPT_CANONICAL_PROFILE,
): string {
  return createHash("sha256").update(canonicalizeReceipt(obj, profile), "utf-8").digest("hex");
}

/**
 * True when the legacy UTF-16 profile could serialize `value` differently
 * from the §3.1 profile: some object has property names the two orders sort
 * differently, or a property name that is not valid Unicode (which only the
 * legacy profile accepts). When false, both profiles produce identical bytes
 * for `value` and every sub-value, so legacy verification cannot change any
 * result and is skipped.
 */
export function receiptKeyOrderDiverges(value: unknown): boolean {
  const stack: unknown[] = [value];
  const seen = new Set<object>();
  while (stack.length > 0) {
    const v = stack.pop();
    if (v === null || typeof v !== "object" || seen.has(v)) continue;
    seen.add(v);
    if (Array.isArray(v)) {
      for (const item of v) stack.push(item);
      continue;
    }
    const keys = Object.keys(v);
    if (keys.some((k) => LONE_SURROGATE_RE.test(k))) return true;
    if (keys.length > 1) {
      const utf16 = [...keys].sort();
      const utf8 = sortKeysUtf8(keys);
      if (utf16.some((k, i) => k !== utf8[i])) return true;
    }
    for (const k of keys) stack.push((v as Record<string, unknown>)[k]);
  }
  return false;
}

// ── Hash primitives ──────────────────────────────────────────────────

/**
 * SHA-256 of raw bytes, returned as 64-char lowercase hex.
 */
export function hashBytes(data: Buffer): string {
  return createHash("sha256").update(data).digest("hex");
}

/**
 * SHA-256 of a UTF-8 string, returned as 64-char lowercase hex.
 *
 * Applies the Sanna text normalization pipeline (spec §3.3):
 *   1. NFC Unicode normalization
 *   2. Line-ending normalization (\r\n and \r → \n)
 *   3. Trailing whitespace stripped from each line
 *   4. Leading/trailing whitespace stripped from the whole string
 *   5. UTF-8 encode → SHA-256
 */
export function hashContent(data: string, truncate: number = 64): string {
  // 1. NFC normalization
  let s = data.normalize("NFC");
  // 2. Line-ending normalization
  s = s.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  // 3. Trailing whitespace per line
  s = s
    .split("\n")
    .map((line) => line.replace(/\s+$/, ""))
    .join("\n");
  // 4. Leading/trailing strip
  s = s.trim();
  // 5. UTF-8 encode + SHA-256
  const hex = createHash("sha256").update(s, "utf-8").digest("hex");
  return hex.slice(0, truncate);
}

/**
 * Canonicalize an object then SHA-256 the canonical JSON bytes.
 * Equivalent to Python's `hash_obj()`.
 */
export function hashObj(obj: unknown): string {
  const canonical = canonicalize(obj);
  return createHash("sha256").update(canonical, "utf-8").digest("hex");
}
