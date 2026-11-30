/**
 * Single-receipt JSON parsing for `sanna verify` / `sanna-verify`.
 *
 * `JSON.parse` silently keeps the last of several members with the same
 * name, so two readers of one receipt file can disagree about its content.
 * The verifier must not accept such a file: a receipt is rejected when any
 * object, at any nesting level, has two members whose decoded names are
 * equal.
 *
 * `JSON.parse` remains the only grammar authority (same accepted inputs,
 * same values, same syntax errors). Only after it succeeds does a single,
 * linear, non-recursive pass over the already-validated text track member
 * names per object scope on an explicit stack. Names are compared after
 * JSON decoding (escapes resolved by `JSON.parse` on the name token itself),
 * by exact UTF-16 code-unit equality: no Unicode normalization, so names that
 * differ only by normalization form stay distinct, as in ordinary JSON.
 * Objects inside arrays, and nested objects, each get their own scope.
 *
 * The same pass checks every number token (spec §3.2). `JSON.parse` reads
 * numbers as binary64, so a token can be rounded before the verifier decides
 * which bytes the signature covers. A nonzero token is admitted only when:
 *
 * 1. its exact value is an integer (`1.0`, `1e2`, `1E+2` and `100` are all
 *    100); a non-integer is refused here, before hashing;
 * 2. that integer equals the parsed Number's own value, compared as exact
 *    integers via BigInt (the shortest `String(Number)` text can show
 *    different digits, e.g. `1152921504606847000` for 2**60); and
 * 3. the canonical rendering of the Number (`JSON.stringify`, e.g. `1e+21`)
 *    denotes that same integer.
 *
 * Otherwise it fails explicitly with `ReceiptNumberError`. An integer that
 * fails (2) or (3) is a parser limitation, not tampering: an exact reader is
 * required to verify it. Exponent and decimal text is normalized without
 * expansion beyond the 309 digits of the largest finite binary64 integer.
 * Integers this reader holds and serializes exactly, in any spelling and
 * including historical exponent-form values such as 1e21, are admitted.
 */

import { isUtf8 } from "node:buffer";

/**
 * A receipt number this reader cannot read without loss. Distinct from
 * `SyntaxError`: the file may be valid JSON that an exact reader verifies.
 */
export class ReceiptNumberError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ReceiptNumberError";
  }
}

/**
 * Decode receipt file bytes as strict UTF-8. Malformed UTF-8 (including
 * encoded surrogates and overlong forms) throws instead of becoming U+FFFD;
 * correctly encoded U+FFFD is ordinary text. A leading BOM is kept, so
 * `JSON.parse` still rejects it exactly as before.
 */
export function decodeReceiptUtf8(bytes: Uint8Array): string {
  if (!isUtf8(bytes)) {
    throw new SyntaxError("Receipt file is not valid UTF-8");
  }
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("utf-8");
}

const QUOTE = 0x22; // "
const BACKSLASH = 0x5c; // \
const LBRACE = 0x7b; // {
const RBRACE = 0x7d; // }
const LBRACKET = 0x5b; // [
const RBRACKET = 0x5d; // ]
const COMMA = 0x2c; // ,
const COLON = 0x3a; // :

const MINUS = 0x2d; // -
const DIGIT_0 = 0x30;
const DIGIT_9 = 0x39;

/** Digits of the largest finite binary64 integer (Number.MAX_VALUE < 1e309). */
const MAX_BINARY64_INTEGER_DIGITS = 309;

/** JSON number grammar; also matches Number rendering such as `1e+21`. */
const NUMBER_TEXT_RE = /^(-?)([0-9]+)(?:\.([0-9]+))?(?:[eE]([+-]?)([0-9]+))?$/;

function isNumberChar(c: number): boolean {
  // Digits, '-', '+', '.', 'e', 'E' -- the only characters of a JSON number.
  return (c >= DIGIT_0 && c <= DIGIT_9) || c === MINUS || c === 0x2b || c === 0x2e ||
    c === 0x65 || c === 0x45;
}

function stripLeadingZeros(s: string): string {
  let i = 0;
  while (i < s.length && s.charCodeAt(i) === DIGIT_0) i += 1;
  return s.slice(i);
}

/**
 * The exact value of JSON number text, without expanding it:
 * |value| = significand * 10**scale, where `significand` has no leading or
 * trailing zeros ("" for zero). `scale` is +/-Infinity when the exponent has
 * more than 15 digits (beyond any expandable or nonzero-representable
 * magnitude). Linear in the text length.
 */
function decompose(text: string): { negative: boolean; significand: string; scale: number } {
  const m = NUMBER_TEXT_RE.exec(text);
  if (m === null) throw new SyntaxError(`Invalid number in JSON: ${text.slice(0, 40)}`); // unreachable
  const [, sign, intPart, fracPart = "", expSign = "", expDigitsRaw = "0"] = m;
  // Index scans, not regex trims: `/0+$/` backtracks quadratically on long
  // runs of zeros.
  const digits = stripLeadingZeros(intPart + fracPart);
  let end = digits.length;
  while (end > 0 && digits.charCodeAt(end - 1) === DIGIT_0) end -= 1;
  const expDigits = stripLeadingZeros(expDigitsRaw);
  const exponent = expDigits.length > 15 ? Infinity : Number(expDigits || "0");
  return {
    negative: sign === "-",
    significand: digits.slice(0, end),
    scale: (expSign === "-" ? -exponent : exponent) - fracPart.length + (digits.length - end),
  };
}

/**
 * Canonical integer text (`-1200`) of decomposed integral text, or null when
 * it has more than MAX_BINARY64_INTEGER_DIGITS digits, so no finite Number
 * can hold it. Never expands beyond that bound.
 */
function integerText(d: { negative: boolean; significand: string; scale: number }): string | null {
  if (d.significand.length + d.scale > MAX_BINARY64_INTEGER_DIGITS) return null;
  return `${d.negative ? "-" : ""}${d.significand}${"0".repeat(d.scale)}`;
}

function parserLimitation(shown: string, at: number, reason: string): ReceiptNumberError {
  return new ReceiptNumberError(
    `Integer ${shown} at position ${at} ${reason} (binary64 parser limitation); ` +
      "an exact reader is required to verify it",
  );
}

/**
 * Throws `ReceiptNumberError` unless `token` (grammar-valid, as accepted by
 * `JSON.parse`) is an integer this reader holds and serializes exactly; see
 * the module comment. Work is bounded: linear in the token length, and no
 * value is expanded beyond MAX_BINARY64_INTEGER_DIGITS digits.
 */
function checkNumberToken(token: string, at: number): void {
  const d = decompose(token);
  if (d.significand === "") return; // zero in any spelling; -0 canonicalizes to 0
  const shown = token.length > 40 ? `${token.slice(0, 40)}...` : token;
  if (d.scale < 0) {
    throw new ReceiptNumberError(
      `Non-integer number ${shown} at position ${at} is not allowed in a receipt (spec §3.2)`,
    );
  }

  const parsed = Number(token); // the value JSON.parse produced for this token
  const exact = integerText(d);
  if (exact === null || !Number.isFinite(parsed)) {
    throw parserLimitation(shown, at, "is outside the binary64 range");
  }
  // The Number's own mathematical value, not its shortest decimal rendering.
  const held = BigInt(parsed).toString();
  if (exact !== held) {
    throw parserLimitation(shown, at, `is not exactly representable; binary64 holds ${held}`);
  }
  // Canonical JSON renders the Number with JSON.stringify (e.g. 1e+21, or
  // 1152921504606847000 for 2**60). That text must denote the same integer.
  const rendered = JSON.stringify(parsed);
  if (integerText(decompose(rendered)) !== held) {
    throw parserLimitation(shown, at, `would be serialized as ${rendered}, a different integer`);
  }
}

/**
 * `JSON.parse` that additionally rejects duplicate object member names at
 * every nesting level with a `SyntaxError`, and non-integers or integers this
 * reader cannot hold and serialize exactly with `ReceiptNumberError`, at the
 * first such token in document order. Invalid JSON throws exactly what
 * `JSON.parse` throws; other valid JSON returns the same value.
 */
export function parseReceiptJson(text: string): unknown {
  const value: unknown = JSON.parse(text);
  const at = scanReceiptText(text);
  if (at >= 0) throw new SyntaxError(`Duplicate object member name in JSON at position ${at}`);
  return value;
}

/**
 * UTF-16 index of the first repeated member name's opening quote, or -1.
 * Throws `ReceiptNumberError` at an inadmissible number token met first.
 * Only called on text `JSON.parse` has accepted; every loop is still bounded
 * by `text.length`, so it terminates on any input.
 */
function scanReceiptText(text: string): number {
  // One entry per open container: a name set for objects, null for arrays.
  const scopes: Array<Set<string> | null> = [];
  let expectName = false;
  const n = text.length;
  let i = 0;
  while (i < n) {
    const c = text.charCodeAt(i);
    if (c === QUOTE) {
      let j = i + 1;
      let escaped = false;
      while (j < n) {
        const d = text.charCodeAt(j);
        if (d === QUOTE) break;
        if (d === BACKSLASH) {
          escaped = true;
          j += 2;
        } else {
          j += 1;
        }
      }
      // Unreachable after JSON.parse; fail closed rather than guess.
      if (j >= n) throw new SyntaxError("Unterminated string in JSON");
      if (expectName) {
        const name = escaped ? (JSON.parse(text.slice(i, j + 1)) as string) : text.slice(i + 1, j);
        const scope = scopes[scopes.length - 1] as Set<string>;
        if (scope.has(name)) return i;
        scope.add(name);
        expectName = false;
      }
      i = j + 1;
      continue;
    }
    switch (c) {
      case LBRACE:
        scopes.push(new Set<string>());
        expectName = true;
        break;
      case LBRACKET:
        scopes.push(null);
        expectName = false;
        break;
      case RBRACE:
      case RBRACKET:
        scopes.pop();
        expectName = false;
        break;
      case COMMA:
        expectName = scopes[scopes.length - 1] != null;
        break;
      case COLON:
        expectName = false;
        break;
      default:
        if (c === MINUS || (c >= DIGIT_0 && c <= DIGIT_9)) {
          // Outside strings only number tokens start with '-' or a digit.
          let j = i + 1;
          while (j < n && isNumberChar(text.charCodeAt(j))) j += 1;
          checkNumberToken(text.slice(i, j), i);
          i = j;
          continue;
        }
        // Whitespace and literals: nothing structural.
        break;
    }
    i += 1;
  }
  return -1;
}
