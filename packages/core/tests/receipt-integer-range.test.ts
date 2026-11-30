/**
 * Receipt writers emit only numbers every SDK reads exactly.
 *
 * A JS Number cannot hold integers beyond 2^53 - 1 exactly (JSON.parse has
 * already rounded them) and JSON.stringify writes |n| >= 1e21 as "1e+21",
 * which Python hashes differently. generateReceipt and signReceipt admit
 * -(2^53 - 1)..2^53 - 1 and reject anything wider before hashing, signing
 * or returning. Verification of existing receipts is unchanged.
 */

import { describe, it, expect, beforeAll } from "vitest";

import { canonicalizeReceipt } from "../src/hashing.js";
import { generateKeypair, getKeyId, sign, sanitizeForSigning } from "../src/crypto.js";
import type { SannaKeypair } from "../src/crypto.js";
import { generateReceipt, signReceipt, computeFingerprints } from "../src/receipt.js";
import type { ReceiptParams } from "../src/receipt.js";
import { verifyReceipt } from "../src/verifier.js";

type R = Record<string, unknown>;

const MAX = Number.MAX_SAFE_INTEGER;
// Ordinary values at and inside the range, nested in arrays and objects.
const IN_RANGE = {
  max: MAX, min: -MAX, count: 42, delta: -7, zero: 0,
  rows: [[MAX, -MAX], [{ n: 1 }, { n: -1 }]],
};
const WIDE = [MAX + 1, -(MAX + 1), 2 ** 64, 1e21, -1e21];

function fresh(extra: Partial<ReceiptParams> = {}): R {
  return generateReceipt({
    correlation_id: "integer-range",
    inputs: { query: "What is the weather report?" },
    outputs: { response: "The weather report is sunny." },
    checks: [{ check_id: "C1", passed: true, severity: "info", evidence: null }],
    agent_identity: { agent_session_id: "integer-range" },
    ...extra,
  }) as unknown as R;
}

const stored = (r: R): R => JSON.parse(JSON.stringify(r)) as R;

const outside = (path: string): RegExp =>
  new RegExp(
    ` at ${path.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")} is outside the interoperable receipt integer range`,
  );

let kp: SannaKeypair;
let rotated: SannaKeypair;
beforeAll(() => {
  kp = generateKeypair("integer-range");
  rotated = generateKeypair("integer-range-rotated");
});

describe("accepted: integers within -(2^53 - 1)..2^53 - 1", () => {
  it("nested in inputs, outputs and a signed extension: generate, sign, verify", () => {
    const r = fresh({
      inputs: { query: "q", limits: IN_RANGE },
      outputs: { response: "a", rows: [[1, -1]] },
      extensions: { "com.example.metrics": IN_RANGE },
    });
    const signed = stored(signReceipt(r, kp.privateKey, "integer-range"));
    const result = verifyReceipt(signed, kp.publicKey);
    expect(result.errors).toEqual([]);
    expect(result.valid).toBe(true);
    expect((signed.extensions as R)["com.example.metrics"]).toEqual(IN_RANGE);
    expect((signed.inputs as R).limits).toEqual(IN_RANGE);
  });

  it("empty inputs, outputs and extensions, optional fields missing", () => {
    const r = fresh({ inputs: {}, outputs: {}, checks: [], extensions: {} });
    const result = verifyReceipt(stored(signReceipt(r, kp.privateKey, "empty")), kp.publicKey);
    expect(result.errors).toEqual([]);
    expect(result.valid).toBe(true);
  });
});

describe("rejected: numbers outside the range", () => {
  it.each(WIDE)("generateReceipt rejects %s nested in inputs, outputs or extensions", (wide) => {
    expect(() => fresh({ inputs: { query: "q", rows: [0, { n: wide }] } })).toThrow(RangeError);
    expect(() => fresh({ inputs: { query: "q", rows: [0, { n: wide }] } }))
      .toThrow(outside("$.inputs.rows[1].n"));
    expect(() => fresh({ outputs: { response: "a", total: wide } }))
      .toThrow(outside("$.outputs.total"));
    expect(() => fresh({ extensions: { "com.example.metrics": { rows: [[1, wide]] } } }))
      .toThrow(outside("$.extensions.com.example.metrics.rows[0][1]"));
  });

  it.each(WIDE)("signReceipt rejects %s in a signed extension and leaves the receipt unchanged", (wide) => {
    const r = fresh();
    r.extensions = { "com.example.metrics": { rows: [[1, wide]] } };
    const before = structuredClone(r);
    expect(() => signReceipt(r, kp.privateKey, "integer-range"))
      .toThrow(outside("$.extensions.com.example.metrics.rows[0][1]"));
    expect(r).toEqual(before);
    expect(r.receipt_signature).toBeUndefined();
  });
});

describe("existing receipts are unchanged", () => {
  it("a TS receipt signed before the range rule, with wide numbers, still verifies on TS", () => {
    const r = fresh();
    r.extensions = { "com.example.metrics": { total: 2 ** 60, big: 1e21, rows: [-(2 ** 60)] } };
    Object.assign(r, computeFingerprints(r));
    // receipt_sig_v1 bytes exactly as signReceipt produced them before the rule.
    const sigBlock: R = {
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
    const result = verifyReceipt(stored(r), kp.publicKey);
    expect(result.errors).toEqual([]);
    expect(result.valid).toBe(true);
  });

  it("re-signing an in-range receipt with a rotated key keeps its evidence", () => {
    const original = stored(
      signReceipt(fresh({ extensions: { "com.example.metrics": IN_RANGE } }), kp.privateKey, "a"),
    );
    const resigned = signReceipt(structuredClone(original), rotated.privateKey, "b");
    expect(resigned.receipt_fingerprint).toBe(original.receipt_fingerprint);
    const result = verifyReceipt(stored(resigned), rotated.publicKey);
    expect(result.errors).toEqual([]);
    expect(result.valid).toBe(true);
  });
});
