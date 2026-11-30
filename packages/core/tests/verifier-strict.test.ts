/**
 * Strict standalone verdict: verifyReceipt(receipt, key, { strict: true }).
 *
 * The strict path (used by `sanna verify --strict` / `sanna-verify --strict`)
 * applies the full pinned receipt schema, compares the short and full
 * fingerprint and the content digests exactly (except for a supported,
 * attributed content omission), and checks the format of all three nested
 * gateway triad digests. The default path is unchanged.
 *
 * Positive controls: ordinary SDK receipts, the saved original signed
 * TypeScript gateway receipt, and a declared hashes_only gateway call.
 * Negative cases are unsigned validator assertions on ordinary data.
 */

import { describe, it, expect } from "vitest";
import { createHash, createPublicKey } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { verifyReceipt, checkGatewayTriad } from "../src/verifier.js";
import { generateKeypair } from "../src/crypto.js";
import { generateReceipt, signReceipt } from "../src/receipt.js";

type R = Record<string, unknown>;

const sha256 = (s: string) => createHash("sha256").update(s, "utf-8").digest("hex");
const STRICT = { strict: true } as const;

const { privateKey, publicKey } = generateKeypair();

const NAMED_CHECK = {
  check_id: "C1",
  name: "Context Grounding",
  passed: true,
  severity: "info",
  evidence: null,
};

function ordinary(overrides: Partial<Parameters<typeof generateReceipt>[0]> = {}): R {
  return generateReceipt({
    correlation_id: "sanna-strict-test",
    inputs: { query: "When is the next delivery?", context: "Deliveries run on Tuesdays." },
    outputs: { response: "Tuesday." },
    checks: [NAMED_CHECK],
    agent_identity: { agent_session_id: "strict-session" },
    ...overrides,
  }) as unknown as R;
}

const errorsFor = (r: ReturnType<typeof verifyReceipt>, check: string) =>
  r.errors_by_check?.[check] ?? [];

describe("verifyReceipt strict — positive controls", () => {
  it("accepts an ordinary signed cv10 receipt", () => {
    const r = verifyReceipt(signReceipt(ordinary(), privateKey, "strict-test"), publicKey, STRICT);
    expect(r.errors).toEqual([]);
    expect(r.valid).toBe(true);
  });

  it("accepts an ordinary signed cv9 receipt (no agent_identity)", () => {
    const receipt = ordinary({ agent_identity: undefined });
    expect(receipt.checks_version).toBe("9");
    const r = verifyReceipt(signReceipt(receipt, privateKey, "strict-test"), publicKey, STRICT);
    expect(r.errors).toEqual([]);
    expect(r.valid).toBe(true);
  });

  it("gives the same verdict as the default path on a conforming receipt", () => {
    const receipt = signReceipt(ordinary(), privateKey, "strict-test");
    const strict = verifyReceipt(receipt, publicKey, STRICT);
    const normal = verifyReceipt(receipt, publicKey);
    expect(strict.valid).toBe(normal.valid);
    expect(strict.errors).toEqual(normal.errors);
    expect(strict.checks_performed).toEqual(normal.checks_performed);
  });

  it("accepts the saved original signed TypeScript gateway receipt", () => {
    const fixture = resolve(import.meta.dirname, "fixtures/ts-gateway-historical-triad-receipt.json");
    const key = createPublicKey(
      "-----BEGIN PUBLIC KEY-----\n" +
        "MCowBQYDK2VwAyEAKdfhNSFoMtm35R76aEEe4E+JGBL4IjBwGHo8g/ZAxeE=\n" +
        "-----END PUBLIC KEY-----\n",
    );
    const receipt = JSON.parse(readFileSync(fixture, "utf-8")) as R;
    const r = verifyReceipt(receipt, key, STRICT);
    expect(r.errors).toEqual([]);
    expect(r.valid).toBe(true);
    expect(r.checks_performed).toContain("gateway_triad");
  });

  it("accepts a declared hashes_only gateway call (supported content omission)", () => {
    // Mirror the gateway emitter: digest the original content, then strip.
    const receipt = generateReceipt({
      correlation_id: "gw-strict-omission",
      inputs: { tool: "echo", args: { text: "water the plants" } },
      outputs: { content: [{ type: "text", text: "Noted." }] },
      checks: [],
      content_mode: "hashes_only",
      content_mode_source: "local_config",
      enforcementSurface: "gateway",
      invariantsScope: "none",
      agent_identity: { agent_session_id: "strict-omission-session" },
      extensions: {
        "com.sanna.gateway": {
          content_omission: {
            content_mode: "hashes_only",
            omitted_paths: ["inputs", "outputs"],
            retained_digests: ["context_hash", "output_hash"],
            independently_rehashable: false,
          },
        },
      },
    }) as unknown as R;
    receipt.inputs = {};
    receipt.outputs = {};
    const r = verifyReceipt(receipt, undefined, STRICT);
    expect(r.errors).toEqual([]);
    expect(r.valid).toBe(true);
    expect(r.warnings.some((w) => w.startsWith("HASHES_ONLY_OMISSION_DECLARED"))).toBe(true);
  });
});

describe("verifyReceipt strict — full pinned schema", () => {
  it("requires CheckResult.name", () => {
    const receipt = ordinary({
      checks: [{ check_id: "C1", passed: true, severity: "info", evidence: null }],
    });
    const r = verifyReceipt(receipt, undefined, STRICT);
    expect(r.valid).toBe(false);
    expect(errorsFor(r, "schema").some((e) => e.includes("/checks/0"))).toBe(true);
  });

  it("requires a registered tool_name", () => {
    const r = verifyReceipt(ordinary({ tool_name: "other-sdk" }), undefined, STRICT);
    expect(r.valid).toBe(false);
    expect(errorsFor(r, "schema").some((e) => e.includes("/tool_name"))).toBe(true);
  });

  it("requires tool_version", () => {
    const receipt = ordinary();
    delete receipt.tool_version;
    const r = verifyReceipt(receipt, undefined, STRICT);
    expect(r.valid).toBe(false);
    expect(errorsFor(r, "schema").some((e) => e.includes("tool_version"))).toBe(true);
  });

  it("rejects an undeclared top-level property", () => {
    const receipt = ordinary();
    receipt.unregistered_field = "x";
    const r = verifyReceipt(receipt, undefined, STRICT);
    expect(r.valid).toBe(false);
    expect(errorsFor(r, "schema").some((e) => e.includes("unregistered_field"))).toBe(true);
  });

  it("keeps the version-conditional rules (agent_identity forbidden at cv 9)", () => {
    const receipt = ordinary({ agent_identity: undefined });
    receipt.agent_identity = { agent_session_id: "s" };
    const r = verifyReceipt(receipt, undefined, STRICT);
    expect(r.valid).toBe(false);
    expect(errorsFor(r, "schema").length).toBeGreaterThan(0);
  });
});

describe("verifyReceipt strict — fingerprint and content digests", () => {
  it("compares the full fingerprint when it is absent", () => {
    const receipt = ordinary();
    delete receipt.full_fingerprint;
    const r = verifyReceipt(receipt, undefined, STRICT);
    expect(r.valid).toBe(false);
    expect(errorsFor(r, "fingerprint").some((e) => e.startsWith("Full fingerprint mismatch"))).toBe(true);
  });

  it("compares the full fingerprint when it is empty", () => {
    const receipt = ordinary();
    receipt.full_fingerprint = "";
    const r = verifyReceipt(receipt, undefined, STRICT);
    expect(r.valid).toBe(false);
    expect(errorsFor(r, "fingerprint").some((e) => e.startsWith("Full fingerprint mismatch"))).toBe(true);
  });

  it.each(["context_hash", "output_hash"])("compares %s when the stored digest is empty", (field) => {
    const receipt = ordinary();
    receipt[field] = "";
    const r = verifyReceipt(receipt, undefined, STRICT);
    expect(r.valid).toBe(false);
    expect(errorsFor(r, "content_hashes").some((e) => e.startsWith(`${field} mismatch`))).toBe(true);
  });

  it("requires recomputable content without a supported omission", () => {
    const receipt = ordinary();
    receipt.outputs = null;
    const r = verifyReceipt(receipt, undefined, STRICT);
    expect(r.valid).toBe(false);
    expect(
      errorsFor(r, "content_hashes").some((e) => e.startsWith("output_hash cannot be recomputed")),
    ).toBe(true);
  });
});

describe("checkGatewayTriad strict — all three nested digest formats", () => {
  const triadReceipt = (reasoning: unknown): R => ({
    inputs: {},
    extensions: {
      "com.sanna.gateway": {
        receipt_triad: {
          input_hash: sha256("i"),
          reasoning_hash: reasoning,
          action_hash: sha256("i"),
          context_limitation: "gateway_boundary",
        },
      },
    },
  });

  it("accepts a 64-hex reasoning_hash", () => {
    const out = checkGatewayTriad(triadReceipt(sha256("")), "utf8_key_order", STRICT);
    expect(out.present).toBe(true);
    expect(out.errors).toEqual([]);
  });

  it.each([["not-a-digest"], [sha256("").toUpperCase()], [sha256("").slice(0, 16)], [null], [undefined]])(
    "rejects reasoning_hash %j",
    (reasoning) => {
      const out = checkGatewayTriad(triadReceipt(reasoning), "utf8_key_order", STRICT);
      expect(out.errors.some((e) => e.startsWith("reasoning_hash has invalid format"))).toBe(true);
    },
  );
});
