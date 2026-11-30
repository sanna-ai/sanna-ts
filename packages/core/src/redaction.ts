/**
 * Sanna Protocol -- Redaction module (SAN-250)
 *
 * Spec section 2.11.1 marker objects: {__redacted__: true, original_hash: '<sha256-hex>'}
 * Cross-SDK byte-identical with sanna-repo's src/sanna/redaction.py.
 */

import { createHash } from "node:crypto";
import { hashReceiptObj } from "./hashing.js";
import { computeFingerprints } from "./receipt.js";

// ── Types ────────────────────────────────────────────────────────────

export interface RedactionMarker {
  __redacted__: true;
  original_hash: string;
}

export interface RedactionConfig {
  enabled: boolean;
  mode?: "hash_only";
  fields?: ReadonlyArray<"arguments" | "result_text">;
}

// ── Python-equivalent JSON serialization ─────────────────────────────

// Mirrors Python's json.dumps with ensure_ascii=True.
// Non-ASCII codepoints get \uXXXX (BMP) or surrogate pair (SMP) escape.
function _escapeStringPython(s: string): string {
  let result = '"';
  for (const ch of s) {
    const code = ch.codePointAt(0)!;
    if (code === 0x22) result += '\\"';
    else if (code === 0x5c) result += "\\\\";
    else if (code === 0x08) result += "\\b";
    else if (code === 0x09) result += "\\t";
    else if (code === 0x0a) result += "\\n";
    else if (code === 0x0c) result += "\\f";
    else if (code === 0x0d) result += "\\r";
    else if (code < 0x20 || code > 0x7e) {
      if (code <= 0xffff) {
        result += "\\u" + code.toString(16).padStart(4, "0");
      } else {
        const high = ((code - 0x10000) >> 10) + 0xd800;
        const low = ((code - 0x10000) & 0x3ff) + 0xdc00;
        result += "\\u" + high.toString(16).padStart(4, "0") + "\\u" + low.toString(16).padStart(4, "0");
      }
    } else {
      result += ch;
    }
  }
  result += '"';
  return result;
}

// Python's sort_keys=True orders str keys by Unicode CODE POINT. JS's default
// Array#sort compares UTF-16 code units, which puts supplementary-plane keys
// (encoded with surrogates 0xD800-0xDFFF) BEFORE BMP keys in 0xE000-0xFFFF:
// e.g. U+10400 before U+E123, where Python puts U+E123 first. Lone surrogates
// compare as their own code point, exactly as Python str comparison does.
function _compareCodePoints(a: string, b: string): number {
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const ca = a.codePointAt(i)!;
    const cb = b.codePointAt(j)!;
    if (ca !== cb) return ca < cb ? -1 : 1;
    i += ca > 0xffff ? 2 : 1;
    j += cb > 0xffff ? 2 : 1;
  }
  if (i < a.length) return 1;
  if (j < b.length) return -1;
  return 0;
}

// Python json.dumps rendering of a JS number.
//
// JS has a single IEEE-754 double type, so int-vs-float identity is not
// recoverable from a JS value: JSON "1" and "1.0" both parse to 1 here, while
// Python json.loads yields int 1 ("1") and float 1.0 ("1.0"). The defined
// mapping is the JSON wire round trip: render the value exactly as Python's
// json.dumps renders what Python's json.loads produces from JS's own JSON
// token for the number (JSON.stringify(v) === String(v) for finite v):
//   - integer token (no ".", no exponent: every integral |v| < 1e21)
//       -> Python int  -> the same digits ("-0" never occurs; String(-0) is "0")
//   - otherwise (non-integral, or integral |v| >= 1e21 rendered "1e+21")
//       -> Python float -> float.__repr__: the same shortest round-trip digits
//          JS uses, in Python notation -- fixed for decimal exponents -4..15,
//          else "d[.ddd]e(+|-)XX" with a sign and at least two exponent digits
//          (1e-05, 1.5e-07, 1e+21), where JS writes 0.00001, 1.5e-7.
// NaN / +-Infinity follow json.dumps' default allow_nan=True ("NaN",
// "Infinity", "-Infinity"); they never arrive from JSON input.
// Known JS limits (no Python parity possible from the JS value alone):
// integral float tokens such as 1.0 / 1e3 / -0.0 (Python "1.0" / "1000.0" /
// "-0.0", here "1" / "1000" / "0"), and integer tokens that a double cannot
// represent exactly (|n| > 2**53 generally), which JSON.parse has already
// rounded. A bigint is rendered as the exact Python int.
function _stringifyNumberPython(value: number): string {
  if (Number.isNaN(value)) return "NaN";
  if (value === Infinity) return "Infinity";
  if (value === -Infinity) return "-Infinity";
  const token = String(value);
  if (/^-?\d+$/.test(token)) return token;
  const [mantissa, expText] = value.toExponential().split("e");
  const exp = Number(expText);
  if (exp >= -4 && exp < 16) {
    // JS also uses fixed notation here, with the same shortest digits.
    return token.includes(".") ? token : `${token}.0`;
  }
  const absExp = Math.abs(exp);
  return `${mantissa}e${exp < 0 ? "-" : "+"}${absExp < 10 ? "0" : ""}${absExp}`;
}

// Byte-identical to Python's json.dumps(value, sort_keys=True) with
// default separators (', ', ': ') and ensure_ascii=True, for JSON-shaped
// values (null, booleans, numbers per _stringifyNumberPython, strings,
// arrays, plain objects with string keys).
// Required for FIX-12 cross-SDK parity of pre-existing-marker re-serialization
// and for the gateway's original_hash recipe (spec 2.11.1).
export function stringifyPythonEquivalent(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (value === true) return "true";
  if (value === false) return "false";
  if (typeof value === "number") {
    return _stringifyNumberPython(value);
  }
  if (typeof value === "bigint") {
    return value.toString();
  }
  if (typeof value === "string") {
    return _escapeStringPython(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((v) => stringifyPythonEquivalent(v)).join(", ") + "]";
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort(_compareCodePoints);
    const pairs = keys.map((k) => `${_escapeStringPython(k)}: ${stringifyPythonEquivalent(obj[k])}`);
    return "{" + pairs.join(", ") + "}";
  }
  return "null";
}

// ── Public: marker construction ──────────────────────────────────────

/**
 * Produce a spec section 2.11.1 marker object.
 * Byte-identical with Python's _make_redaction_marker:
 *   normalized = unicodedata.normalize("NFC", original_value)
 *   digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
 */
export function makeRedactionMarker(value: string): RedactionMarker {
  const normalized = value.normalize("NFC");
  const digest = createHash("sha256").update(normalized, "utf-8").digest("hex");
  return { __redacted__: true, original_hash: digest };
}

// ── Internal: apply markers and recompute hashes ──────────────────────

/**
 * Internal engine. Mirrors Python's _apply_redaction_markers line-by-line.
 * Applies spec section 2.11.1 markers to inputs.context and/or outputs.response,
 * then recomputes context_hash, output_hash, redacted_fields, and fingerprints.
 * Mutates receipt in-place (matches Python dict mutation pattern).
 */
export function applyRedactionMarkers(
  receipt: Record<string, unknown>,
  redactionFields: string[],
): [Record<string, unknown>, string[]] {
  const redactedPaths: string[] = [];

  // "arguments" field maps to inputs.context (mirrors Python redaction_fields)
  if (redactionFields.includes("arguments")) {
    const inputsObj = receipt.inputs as Record<string, unknown> | undefined;
    if (inputsObj) {
      const ctx = inputsObj.context;
      if (ctx) {
        if (
          typeof ctx === "object" &&
          ctx !== null &&
          (ctx as Record<string, unknown>).__redacted__ === true
        ) {
          // FIX-12 (spec section 2.11.4): pre-existing marker dict -- re-redact via
          // Python-equivalent json.dumps(sort_keys=True, ensure_ascii=True) serialization.
          const serialized = stringifyPythonEquivalent(ctx);
          inputsObj.context = makeRedactionMarker(serialized);
          redactedPaths.push("inputs.context");
        } else if (typeof ctx === "string") {
          inputsObj.context = makeRedactionMarker(ctx);
          redactedPaths.push("inputs.context");
        }
      }
    }
  }

  // "result_text" field maps to outputs.response
  if (redactionFields.includes("result_text")) {
    const outputsObj = receipt.outputs as Record<string, unknown> | undefined;
    if (outputsObj) {
      const resp = outputsObj.response;
      if (resp) {
        if (
          typeof resp === "object" &&
          resp !== null &&
          (resp as Record<string, unknown>).__redacted__ === true
        ) {
          // FIX-12: pre-existing marker dict in outputs.response
          const serialized = stringifyPythonEquivalent(resp);
          outputsObj.response = makeRedactionMarker(serialized);
          redactedPaths.push("outputs.response");
        } else if (typeof resp === "string") {
          outputsObj.response = makeRedactionMarker(resp);
          redactedPaths.push("outputs.response");
        }
      }
    }
  }

  if (redactedPaths.length === 0) {
    return [receipt, redactedPaths];
  }

  // Recompute content hashes from marker-bearing inputs/outputs
  const updatedInputs = (receipt.inputs ?? {}) as Record<string, unknown>;
  const updatedOutputs = (receipt.outputs ?? {}) as Record<string, unknown>;
  receipt.context_hash = hashReceiptObj(updatedInputs);
  receipt.output_hash = hashReceiptObj(updatedOutputs);

  // Record redaction metadata
  receipt.redacted_fields = redactedPaths;

  // Recompute fingerprints (cv-dispatched; mirrors Python's inline formula)
  const { receipt_fingerprint, full_fingerprint } = computeFingerprints(receipt);
  receipt.receipt_fingerprint = receipt_fingerprint;
  receipt.full_fingerprint = full_fingerprint;

  return [receipt, redactedPaths];
}

// ── Public: applyRedaction wrapper ───────────────────────────────────

/**
 * Apply redaction markers to a receipt according to the provided config.
 * Returns [updatedReceipt, redactedPaths].
 * If config.enabled is false, returns the receipt unchanged with empty paths.
 */
export function applyRedaction(
  receipt: Record<string, unknown>,
  config: RedactionConfig,
): [Record<string, unknown>, string[]] {
  if (!config.enabled) {
    return [receipt, []];
  }
  return applyRedactionMarkers(
    receipt,
    (config.fields as string[] | undefined) ?? ["arguments", "result_text"],
  );
}
