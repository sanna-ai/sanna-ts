/**
 * Gateway Receipt Triad input/action commitment (spec §7.2) in verifyReceipt.
 *
 * Shared vectors: the same literals are asserted by the Python SDK
 * (sanna tests/test_verify_triad.py) and packages/gateway/tests/receipt-v2.test.ts.
 */

import { describe, it, expect } from "vitest";
import { createHash, createPublicKey } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { verifyReceipt, checkGatewayTriad } from "../src/verifier.js";
import { generateKeypair } from "../src/crypto.js";
import { generateReceipt, signReceipt } from "../src/receipt.js";

const sha256 = (s: string) => createHash("sha256").update(s, "utf-8").digest("hex");

const SPEC_TOOL = "API-post-search";
const SPEC_DIGEST = sha256('{"args":{"query":"test"},"tool":"API-post-search"}');
// Commitment written by earlier TypeScript gateways for the same call.
const HISTORICAL_TS_DIGEST = sha256('{"arguments":{"query":"test"},"tool_name":"API-post-search"}');
// Python gateway inputs.context: json.dumps(arguments, sort_keys=True).
const PY_CONTEXT = '{"_justification": "looking for data", "query": "test"}';

const { privateKey, publicKey } = generateKeypair();

function gatewayExtension(digest: string, action?: Record<string, unknown>) {
  return {
    "com.sanna.gateway": {
      receipt_triad: {
        input_hash: digest,
        reasoning_hash: sha256(""),
        action_hash: digest,
        context_limitation: "gateway_boundary",
      },
      ...(action ? { action } : {}),
    },
  };
}

function signedGatewayReceipt(
  inputs: Record<string, unknown>,
  digest: string,
  action?: Record<string, unknown>,
): Record<string, unknown> {
  const receipt = generateReceipt({
    correlation_id: "gw-triad-test",
    inputs,
    outputs: { content: [] },
    checks: [{ check_id: "C1", passed: true, severity: "info", evidence: null }],
    extensions: gatewayExtension(digest, action),
  }) as unknown as Record<string, unknown>;
  signReceipt(receipt, privateKey, "triad-test");
  return receipt;
}

const tsLayout = (digest: string) =>
  signedGatewayReceipt({ tool: SPEC_TOOL, args: { query: "test" } }, digest);
const pyLayout = (digest: string) =>
  signedGatewayReceipt({ query: SPEC_TOOL, context: PY_CONTEXT }, digest, { tool: SPEC_TOOL });

const triadWarnings = (r: { warnings: string[] }) =>
  r.warnings.filter((w) => w.startsWith("GATEWAY_TRIAD_"));

describe("verifyReceipt — gateway triad (spec §7.2)", () => {
  for (const [label, layout] of [["TypeScript", tsLayout], ["Python", pyLayout]] as const) {
    it(`accepts the protocol {tool, args} commitment (${label} layout)`, () => {
      const result = verifyReceipt(layout(SPEC_DIGEST), publicKey);
      expect(result.errors).toEqual([]);
      expect(result.valid).toBe(true);
      expect(result.checks_performed).toContain("gateway_triad");
      expect(triadWarnings(result)).toEqual([]);
    });

    it(`rejects a wrong recomputable commitment (${label} layout)`, () => {
      const wrong = sha256('{"args":{"query":"other"},"tool":"API-post-search"}');
      const result = verifyReceipt(layout(wrong), publicKey);
      expect(result.valid).toBe(false);
      expect(result.errors.some((e) => e.startsWith("input_hash mismatch"))).toBe(true);
    });
  }

  it("accepts the historical TypeScript commitment only with a label", () => {
    const result = verifyReceipt(tsLayout(HISTORICAL_TS_DIGEST), publicKey);
    expect(result.valid).toBe(true);
    expect(triadWarnings(result)).toHaveLength(1);
    expect(triadWarnings(result)[0]).toMatch(/^GATEWAY_TRIAD_HISTORICAL_TS_SHAPE/);
  });

  it("does not accept the historical shape for the Python layout", () => {
    const result = verifyReceipt(pyLayout(HISTORICAL_TS_DIGEST), publicKey);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.startsWith("input_hash mismatch"))).toBe(true);
  });

  it("reports missing tool-call inputs as not recomputed (hashes_only shape)", () => {
    const result = verifyReceipt(signedGatewayReceipt({}, SPEC_DIGEST), publicKey);
    expect(result.valid).toBe(true);
    expect(result.checks_performed).not.toContain("gateway_triad");
    expect(triadWarnings(result)).toHaveLength(1);
    expect(triadWarnings(result)[0]).toMatch(/^GATEWAY_TRIAD_NOT_RECOMPUTED/);
  });

  it.each([
    [{ tool: SPEC_TOOL, args: { __redacted__: true, original_hash: "a".repeat(64) } }, undefined],
    [{ query: SPEC_TOOL, context: '{"query": "private-value", "x": "\n[TRUNCATED' }, { tool: SPEC_TOOL }],
    // Python hashes non-integer floats as "__float:<repr>"; not reproduced here.
    [{ query: SPEC_TOOL, context: '{"query": "private-value", "x": 1.5}' }, { tool: SPEC_TOOL }],
  ])("skips without exposing content: %j", (inputs, action) => {
    const receipt = { inputs, extensions: gatewayExtension(SPEC_DIGEST, action) };
    const out = checkGatewayTriad(receipt, "utf8_key_order");
    expect(out.errors).toEqual([]);
    expect(out.recomputed).toBe(false);
    expect(out.warnings).toHaveLength(1);
    expect(out.warnings[0]).toMatch(/^GATEWAY_TRIAD_NOT_RECOMPUTED/);
    expect(out.warnings[0]).not.toContain("private-value");
  });
});

describe("verifyReceipt — saved TypeScript gateway receipt (historical commitment)", () => {
  const fixture = resolve(import.meta.dirname, "fixtures/ts-gateway-historical-triad-receipt.json");
  const key = createPublicKey(
    "-----BEGIN PUBLIC KEY-----\n" +
      "MCowBQYDK2VwAyEAKdfhNSFoMtm35R76aEEe4E+JGBL4IjBwGHo8g/ZAxeE=\n" +
      "-----END PUBLIC KEY-----\n",
  );
  const load = () => JSON.parse(readFileSync(fixture, "utf-8")) as Record<string, unknown>;

  it("still verifies, labelled as the historical shape", () => {
    const result = verifyReceipt(load(), key);
    expect(result.errors).toEqual([]);
    expect(result.valid).toBe(true);
    expect(result.checks_performed).toContain("gateway_triad");
    expect(triadWarnings(result)[0]).toMatch(/^GATEWAY_TRIAD_HISTORICAL_TS_SHAPE/);
  });

  it("a changed argument no longer matches the commitment", () => {
    const receipt = load();
    ((receipt.inputs as Record<string, unknown>).args as Record<string, unknown>).text = "changed";
    const out = checkGatewayTriad(receipt, "utf8_key_order");
    expect(out.errors.some((e) => e.startsWith("input_hash mismatch"))).toBe(true);
  });
});
