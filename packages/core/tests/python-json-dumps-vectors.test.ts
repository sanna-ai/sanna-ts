/**
 * original_hash serialization parity with Python json.dumps(sort_keys=True).
 *
 * The gateway's spec 2.11.1 marker recipe for structured values is
 *   original_hash = sha256(NFC(json.dumps(value, sort_keys=True)).encode("utf-8"))
 * with CPython defaults. stringifyPythonEquivalent implements json.dumps.
 *
 * Defects covered:
 *  1. Key order used JS UTF-16 code-unit sorting; Python sorts by code point.
 *     Supplementary-plane keys (surrogates 0xD800-0xDFFF) were placed before
 *     BMP keys in 0xE000-0xFFFF (U+10400 before U+E123), so the marker hash
 *     diverged from Python for such arguments.
 *  2. Numbers used JS String(): 1e-05 / 1.5e-07 were written 0.00001 /
 *     1.5e-7, and NaN / Infinity became null instead of Python's NaN /
 *     Infinity (allow_nan=True default).
 *
 * Vectors: tests/fixtures/python-json-dumps-vectors.json (shared format; the
 * fixture's description carries a CPython one-liner to confirm every
 * expected string). Published spec vectors must be unchanged.
 */

import { describe, it, expect } from "vitest";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { makeRedactionMarker, stringifyPythonEquivalent } from "../src/redaction.js";

interface JsonDumpsVector {
  vector_id: string;
  description: string;
  input: unknown;
  expected_python_json: string;
  legacy_ts_serialization?: string;
  ts_serialization?: string;
}

const FIXTURE = resolve(import.meta.dirname, "fixtures/python-json-dumps-vectors.json");
const PUBLISHED = resolve(import.meta.dirname, "../../../spec/fixtures/gateway-redaction-vectors.json");

const data = JSON.parse(readFileSync(FIXTURE, "utf-8")) as {
  vectors: JsonDumpsVector[];
  js_numeric_limits: JsonDumpsVector[];
};

const sha256Nfc = (s: string): string =>
  createHash("sha256").update(s.normalize("NFC"), "utf-8").digest("hex");

const PRINTABLE_ASCII = /^[\x20-\x7e]*$/;

describe("stringifyPythonEquivalent: cross-language json.dumps vectors", () => {
  it("fixture carries every expected vector", () => {
    expect(data.vectors.map((v) => v.vector_id)).toEqual([
      "keys-bmp-private-use-vs-supplementary",
      "keys-mixed-planes-nested",
      "string-escapes-ensure-ascii",
      "structured-nfd-not-merged",
      "structured-nfc-counterpart",
      "numbers-wire-round-trip",
      "json-literals-and-nesting",
    ]);
    expect(data.js_numeric_limits.map((v) => v.vector_id)).toEqual([
      "limit-integral-float-token",
      "limit-integral-exponent-token",
      "limit-negative-zero-float",
      "limit-integer-beyond-double-precision",
    ]);
  });

  it.each(data.vectors.map((v) => [v.vector_id, v] as const))(
    "%s: byte-identical to Python json.dumps(sort_keys=True); marker hash follows",
    (_id, v) => {
      const s = stringifyPythonEquivalent(v.input);
      expect(s).toBe(v.expected_python_json);
      expect(PRINTABLE_ASCII.test(s)).toBe(true); // ensure_ascii=True
      expect(makeRedactionMarker(s)).toEqual({
        __redacted__: true,
        original_hash: sha256Nfc(v.expected_python_json),
      });
    },
  );

  it.each(
    data.vectors
      .filter((v) => v.legacy_ts_serialization !== undefined)
      .map((v) => [v.vector_id, v] as const),
  )("%s: pins a real pre-fix divergence (legacy output != Python, new output != legacy)", (_id, v) => {
    expect(v.legacy_ts_serialization).not.toBe(v.expected_python_json);
    expect(stringifyPythonEquivalent(v.input)).not.toBe(v.legacy_ts_serialization);
    expect(sha256Nfc(v.legacy_ts_serialization!)).not.toBe(sha256Nfc(v.expected_python_json));
  });

  it("structured NFD and NFC spellings stay distinct (NFC runs after ensure_ascii, as in Python)", () => {
    const byId = new Map(data.vectors.map((v) => [v.vector_id, v]));
    const nfd = stringifyPythonEquivalent(byId.get("structured-nfd-not-merged")!.input);
    const nfc = stringifyPythonEquivalent(byId.get("structured-nfc-counterpart")!.input);
    expect(nfd).not.toBe(nfc);
    expect(makeRedactionMarker(nfd).original_hash).not.toBe(makeRedactionMarker(nfc).original_hash);
    // Bare strings, by contrast, are NFC-merged (published marker-unicode-nfc-vs-nfd).
    expect(makeRedactionMarker("café")).toEqual(makeRedactionMarker("café"));
  });
});

describe("stringifyPythonEquivalent: code-point key order", () => {
  it("U+E123 sorts before U+10400 (Python str ordering), regardless of insertion order", () => {
    const expected = '{"\\ue123": 1, "\\ud801\\udc00": 2}';
    expect(stringifyPythonEquivalent({ "\u{10400}": 2, "": 1 })).toBe(expected);
    expect(stringifyPythonEquivalent({ "": 1, "\u{10400}": 2 })).toBe(expected);
  });

  it("lone surrogate keys order by their own code point, as Python does", () => {
    // Python: sorted(["\U00010000", "\udbff", "", "\ud800"])
    //   -> ["\ud800", "\udbff", "", "\U00010000"]
    expect(
      stringifyPythonEquivalent({ "\u{10000}": 4, "": 3, "\uDBFF": 2, "\uD800": 1 }),
    ).toBe('{"\\ud800": 1, "\\udbff": 2, "\\ue000": 3, "\\ud800\\udc00": 4}');
  });

  it("a key that is a prefix sorts first; ASCII ordering unchanged", () => {
    expect(stringifyPythonEquivalent({ ab: 2, a: 1, B: 0, "": -1 })).toBe('{"": -1, "B": 0, "a": 1, "ab": 2}');
  });
});

describe("stringifyPythonEquivalent: numbers (Python int / float.__repr__)", () => {
  it.each([
    [0, "0"],
    [-0, "0"],
    [42, "42"],
    [-7, "-7"],
    [2 ** 53, "9007199254740992"],
    [1e20, "100000000000000000000"],
    [0.5, "0.5"],
    [0.0001, "0.0001"],
    [0.000123, "0.000123"],
    [1e-5, "1e-05"],
    [1.234e-5, "1.234e-05"],
    [1e-7, "1e-07"],
    [-1e-100, "-1e-100"],
    [5e-324, "5e-324"],
    [123456789012345.6, "123456789012345.6"],
    [1e21, "1e+21"],
    [1.5e300, "1.5e+300"],
    [Number.MAX_VALUE, "1.7976931348623157e+308"],
  ] as const)("%s -> %s", (n, expected) => {
    expect(stringifyPythonEquivalent(n)).toBe(expected);
  });

  it("non-finite values follow json.dumps' default allow_nan=True", () => {
    // Python: json.dumps([float("nan"), float("inf"), float("-inf")]) == '[NaN, Infinity, -Infinity]'
    expect(stringifyPythonEquivalent([NaN, Infinity, -Infinity])).toBe("[NaN, Infinity, -Infinity]");
  });

  it("bigint renders as the exact Python int", () => {
    expect(stringifyPythonEquivalent({ v: 12345678901234567891n })).toBe('{"v": 12345678901234567891}');
  });

  it.each(data.js_numeric_limits.map((v) => [v.vector_id, v] as const))(
    "%s: documented JS numeric limit (no Python parity from the JS value)",
    (_id, v) => {
      const s = stringifyPythonEquivalent(v.input);
      expect(s).not.toBe(v.expected_python_json);
      if (v.ts_serialization !== undefined) expect(s).toBe(v.ts_serialization);
    },
  );
});

describe("published spec vectors are preserved", () => {
  const published = JSON.parse(readFileSync(PUBLISHED, "utf-8")) as {
    marker_vectors: Array<Record<string, unknown>>;
    fix12_injection_guard_vectors: Array<{
      pre_existing_marker_input: unknown;
      expected_python_equivalent_json_serialization: string;
      expected_marker_after_re_redaction: unknown;
    }>;
  };

  it("fix12 vectors: serialization and marker unchanged", () => {
    expect(published.fix12_injection_guard_vectors.length).toBeGreaterThan(0);
    for (const v of published.fix12_injection_guard_vectors) {
      const s = stringifyPythonEquivalent(v.pre_existing_marker_input);
      expect(s).toBe(v.expected_python_equivalent_json_serialization);
      expect(makeRedactionMarker(s)).toEqual(v.expected_marker_after_re_redaction);
    }
  });

  it("string marker vectors unchanged", () => {
    for (const v of published.marker_vectors) {
      if (typeof v.input === "string") {
        expect(makeRedactionMarker(v.input)).toEqual(v.expected_marker);
      } else {
        expect(makeRedactionMarker(v.input_nfc as string)).toEqual(v.expected_marker_for_both);
        expect(makeRedactionMarker(v.input_nfd as string)).toEqual(v.expected_marker_for_both);
      }
    }
  });
});
