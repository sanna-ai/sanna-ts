/**
 * parseReceiptJson conformance: duplicate member names in one object scope
 * are rejected; everything else behaves exactly like JSON.parse. CLI wiring
 * (both bins, json/summary/strict) is covered in sanna-verify-bin.test.ts.
 */
import { describe, it, expect } from "vitest";

import { parseReceiptJson } from "../src/receipt-json.js";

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
