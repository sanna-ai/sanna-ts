/**
 * parseReceiptJson conformance: duplicate member names in one object scope
 * are rejected; non-integers, and integers this reader cannot hold and
 * serialize exactly, fail explicitly (spec §3.2); everything else behaves
 * exactly like JSON.parse. Receipt file bytes are decoded as strict UTF-8.
 * CLI wiring (both bins, json/summary/strict) is covered in
 * sanna-verify-bin.test.ts.
 */
import { describe, it, expect } from "vitest";

import {
  canonicalizeReceipt,
  LEGACY_RECEIPT_CANONICAL_PROFILE,
  RECEIPT_CANONICAL_PROFILE,
} from "@sanna-ai/core";
import { generateKeypair, getKeyId, sign, sanitizeForSigning } from "../../core/src/crypto.js";
import { generateReceipt, computeFingerprints } from "../../core/src/receipt.js";
import { verifyReceipt } from "../../core/src/verifier.js";

import { decodeReceiptUtf8, parseReceiptJson, ReceiptNumberError } from "../src/receipt-json.js";

const S = String.fromCodePoint(0x10400); // supplementary plane (surrogate pair)
const P = String.fromCodePoint(0xe123); // BMP private use

function thrown(fn: () => unknown): Error | undefined {
  try {
    fn();
  } catch (e) {
    return e as Error;
  }
  return undefined;
}

describe("parseReceiptJson", () => {
  // Valid JSON grammar, identical repeated values: only the repetition differs.
  it.each<[string, string]>([
    ["root", '{"a":1,"a":1}'],
    ["root, not adjacent", '{"a":1,"b":2,"a":1}'],
    ["nested object", '{"o":{"a":1,"a":1}}'],
    ["object in array", '[{"a":1},{"a":1,"a":1}]'],
    ["after a closed inner scope", '{"a":{"a":1},"a":{"a":1}}'],
    ["escaped vs literal", '{"a":1,"\\u0061":1}'],
    ["escaped quote in name", '{"k\\"q":1,"k\\u0022q":1}'],
    ["supplementary, escaped vs literal", `{"${S}":1,"\\ud801\\udc00":1}`],
  ])("rejects duplicate: %s", (_label, text) => {
    expect(() => JSON.parse(text)).not.toThrow();
    const e = thrown(() => parseReceiptJson(text));
    expect(e).toBeInstanceOf(SyntaxError);
    expect(e?.message).toMatch(/^Duplicate object member name in JSON at position \d+$/);
  });

  it.each<[string, string]>([
    ["scalars and whitespace", ' [ 0 , -1.5e10 , true , null , "" , { } ]\r\n'],
    ["same name in sibling and nested scopes", '[{"a":1},{"a":{"a":1}},[{"a":1}]]'],
    ["structure and names inside strings", '{"a":"{\\"a\\":1,\\"a\\":1}","b":"[,:]}{","c":"a"}'],
    ["distinct escaped names", '{"k\\"q":1,"k\\\\":2,"k":3,"":4}'],
    ["single __proto__", '{"__proto__":{"x":1},"constructor":1}'],
    ["Unicode names", JSON.stringify({ [S]: 1, [P]: 2, n: [{ [S]: 1, [P]: 2 }] })],
    ["normalization forms stay distinct", '{"\\u00e9":1,"e\\u0301":1}'],
  ])("accepts like JSON.parse: %s", (_label, text) => {
    expect(parseReceiptJson(text)).toEqual(JSON.parse(text));
  });

  it.each(["", "{", '{"a', '{"a\\', '{"a":1,}', '{"a":1}}', "[1 2]", "{'a':1}"])(
    "invalid JSON %j throws what JSON.parse throws",
    (text) => {
      const expected = thrown(() => JSON.parse(text));
      const actual = thrown(() => parseReceiptJson(text));
      expect(expected).toBeInstanceOf(SyntaxError);
      expect(actual).toBeInstanceOf(SyntaxError);
      expect(actual?.message).toBe(expected?.message);
    },
  );
});

// ── Exact numbers (spec §3.2) ─────────────────────────────────────────

const PROFILES = [RECEIPT_CANONICAL_PROFILE, LEGACY_RECEIPT_CANONICAL_PROFILE];

function canonV(token: string, profile = RECEIPT_CANONICAL_PROFILE): string {
  const parsed = parseReceiptJson(`{"v":${token}}`);
  return canonicalizeReceipt(parsed, profile);
}

describe("parseReceiptJson numbers", () => {
  it.each<[string[], string]>([
    [["100", "100.0", "1e2", "1E+2", "1.00e2", "10e1", "1000e-1", "0.1e3"], "100"],
    [["-71", "-71.0", "-7.1e1", "-710e-1"], "-71"],
    [["0", "-0", "0.0", "-0.0", "0e5", "-0E-5"], "0"],
    [["9007199254740991", "9007199254740991.0", "9.007199254740991e15"], "9007199254740991"],
    // Exponent-form rendering of exactly representable integers >= 1e21.
    [["1e21", "1E+21", "1.0e21", "10e20", "1000000000000000000000"], "1e+21"],
    [["-1e21", "-1000000000000000000000.0"], "-1e+21"],
    [["1.5e22", "15e21", "15000000000000000000000"], "1.5e+22"],
  ])("integral spellings %j canonicalize to %s under both profiles", (tokens, expected) => {
    for (const profile of PROFILES) {
      for (const token of tokens) {
        expect(canonV(token, profile), token).toBe(`{"v":${expected}}`);
      }
    }
  });

  // Integers binary64 holds exactly and renders as the same integer,
  // including historical exponent-form values written by JSON.stringify.
  it.each([2 ** 53 - 1, -(2 ** 53 - 1), 2 ** 53, 1e20, 1e21, -1e21, 1e22, 1.5e22])(
    "historical integer %s is unchanged",
    (n) => {
      const token = String(n);
      expect(parseReceiptJson(`{"v":${token}}`)).toEqual(JSON.parse(`{"v":${token}}`));
      for (const profile of PROFILES) expect(canonV(token, profile)).toBe(`{"v":${token}}`);
    },
  );

  it("shortest Number text is not the Number's integer value", () => {
    // Why representability is checked with BigInt, not String(Number).
    expect(String(2 ** 60)).toBe("1152921504606847000");
    expect(BigInt(2 ** 60).toString()).toBe("1152921504606846976");
  });

  it.each<[string, RegExp]>([
    // Not representable: binary64 holds a different integer.
    ["9007199254740993", /binary64 holds 9007199254740992\b/], // 2^53 + 1
    ["-9007199254740993", /binary64 holds -9007199254740992\b/],
    ["9.007199254740993e15", /binary64 holds 9007199254740992\b/],
    ["1152921504606847000", /binary64 holds 1152921504606846976\b/], // String(2**60)
    ["18446744073709552000", /binary64 holds 18446744073709551616\b/], // String(2**64)
    ["1e23", /binary64 holds 99999999999999991611392\b/],
    ["123456789012345678901234567890", /not exactly representable/],
    // Representable, but the canonical rendering denotes another integer.
    ["1152921504606846976", /serialized as 1152921504606847000\b/], // exact 2^60
    ["18446744073709551616", /serialized as 18446744073709552000\b/], // exact 2^64
    ["-18446744073709551616", /serialized as -18446744073709552000\b/],
    // Beyond binary64 range; never expanded.
    ["1e309", /outside the binary64 range/],
    ["1e400", /outside the binary64 range/],
    ["1" + "0".repeat(400), /outside the binary64 range/],
    ["1e" + "9".repeat(40), /outside the binary64 range/],
    ["1e+" + "0".repeat(50) + "9".repeat(30), /outside the binary64 range/],
  ])("integer %s it cannot hold and serialize exactly fails explicitly", (token, reason) => {
    expect(() => JSON.parse(`{"v":${token}}`)).not.toThrow();
    let err: unknown;
    try {
      parseReceiptJson(`{"a":[{"v":${token}}]}`);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(ReceiptNumberError);
    expect(err).not.toBeInstanceOf(SyntaxError);
    expect((err as Error).message).toMatch(/parser limitation/);
    expect((err as Error).message).toMatch(reason);
  });

  it.each([
    "0.5",
    "0.1",
    "-3.14",
    "71.43",
    "1e-1",
    "1.5e0",
    // Non-integers binary64 would round to an integer.
    "1.0000000000000000001",
    "-1.0000000000000000001",
    "9007199254740992.5",
    "123456789012345678901234567890.5",
    "1e-400",
    "-1e-400",
    "1e-" + "9".repeat(40),
  ])("non-integer %s is refused before hashing", (token) => {
    expect(() => JSON.parse(`{"v":${token}}`)).not.toThrow();
    expect(() => parseReceiptJson(`{"v":${token}}`)).toThrow(ReceiptNumberError);
    expect(() => parseReceiptJson(`{"v":${token}}`)).toThrow(/^Non-integer number .* is not allowed/);
  });

  it("ignores digits inside strings and member names", () => {
    const text = '{"9007199254740993":"1.0000000000000000001","n":[1,{"m":-2}]}';
    expect(parseReceiptJson(text)).toEqual(JSON.parse(text));
  });

  it("still reports duplicates and grammar errors as SyntaxError", () => {
    expect(() => parseReceiptJson('{"a":1.0,"a":1.0}')).toThrow(SyntaxError);
    expect(() => parseReceiptJson("[1.]")).toThrow(SyntaxError);
  });

  it("a historical TS receipt with exponent-form integers is read and verifies", () => {
    // receipt_sig_v1 bytes exactly as signReceipt produced them before the
    // writer range rule (same construction as core receipt-integer-range).
    const kp = generateKeypair("historical-1e21");
    const r = generateReceipt({
      correlation_id: "historical-1e21",
      inputs: { query: "What is the weather report?" },
      outputs: { response: "The weather report is sunny." },
      checks: [{ check_id: "C1", passed: true, severity: "info", evidence: null }],
      agent_identity: { agent_session_id: "historical-1e21" },
    }) as unknown as Record<string, unknown>;
    r.extensions = { "com.example.metrics": { big: 1e21, rows: [-1e21, 2 ** 53] } };
    Object.assign(r, computeFingerprints(r));
    const sigBlock: Record<string, unknown> = {
      signature: "",
      key_id: getKeyId(kp.privateKey),
      signed_by: "pre-change",
      signed_at: "2026-01-15T00:00:00.000Z",
      scheme: "receipt_sig_v1",
    };
    r.receipt_signature = sigBlock;
    sigBlock.signature = sign(
      Buffer.from(canonicalizeReceipt(sanitizeForSigning(r)), "utf-8"),
      kp.privateKey,
    );

    const text = JSON.stringify(r, null, 2);
    expect(text).toContain('"big": 1e+21');
    const parsed = parseReceiptJson(text) as Record<string, unknown>;
    const result = verifyReceipt(parsed, kp.publicKey);
    expect(result.errors).toEqual([]);
    expect(result.valid).toBe(true);
  });
});

// ── Strict UTF-8 ─────────────────────────────────────────────────────

describe("decodeReceiptUtf8", () => {
  const enc = (s: string) => Buffer.from(s, "utf-8");
  const bytes = (...parts: Array<string | number[]>) =>
    Buffer.concat(parts.map((p) => (typeof p === "string" ? enc(p) : Buffer.from(p))));

  it.each<[string, Buffer]>([
    ["invalid byte", bytes('{"v":"', [0xff], '"}')],
    ["truncated sequence", bytes('{"v":"', [0xc3], '"}')],
    ["overlong", bytes('{"v":"', [0xc0, 0xaf], '"}')],
    ["encoded surrogate", bytes('{"v":"', [0xed, 0xa0, 0x80], '"}')],
    ["Latin-1 in a name", bytes('{"', [0xe9], '":1}')],
  ])("rejects malformed UTF-8: %s", (_label, buf) => {
    expect(() => decodeReceiptUtf8(buf)).toThrow(/not valid UTF-8/);
  });

  it("keeps a correctly encoded U+FFFD and other valid Unicode", () => {
    const text = `{"v":"a�b","${S}":"é","n":"é"}`;
    const decoded = decodeReceiptUtf8(enc(text));
    expect(decoded).toBe(text);
    expect(parseReceiptJson(decoded)).toEqual(JSON.parse(text));
  });

  it("keeps a leading BOM, so it is still refused as before", () => {
    const buf = bytes([0xef, 0xbb, 0xbf], "{}");
    const decoded = decodeReceiptUtf8(buf);
    expect(decoded).toBe(buf.toString("utf-8"));
    expect(decoded.charCodeAt(0)).toBe(0xfeff);
    expect(() => parseReceiptJson(decoded)).toThrow(SyntaxError);
  });

  it("decodes a Uint8Array view at an offset", () => {
    const backing = bytes("xx", '{"v":1}');
    const view = new Uint8Array(backing.buffer, backing.byteOffset + 2, backing.byteLength - 2);
    expect(decodeReceiptUtf8(view)).toBe('{"v":1}');
  });
});
