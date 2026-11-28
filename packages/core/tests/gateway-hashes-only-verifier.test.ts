/**
 * Gateway receipt privacy: verifier handling of hashes_only call receipts.
 *
 * Spec 2.14: content_mode="hashes_only" means inputs/outputs are stripped and
 * only content hashes are retained. A genuine gateway hashes_only call receipt
 * therefore carries empty `inputs` / `outputs` containers (the schema requires
 * both objects) while context_hash / output_hash remain the emitter's honest
 * digests of the ORIGINAL content -- which the verifier cannot recompute.
 *
 * The verifier must:
 *   - grant the rehash exemption ONLY to that genuine stripped shape
 *     (gateway surface, non-manifest-family event, both containers empty,
 *     both digests 64-hex) and surface a diagnostic warning;
 *   - keep fingerprint and Ed25519 checks fully in force;
 *   - reject malformed digests and any retained payload under the claim;
 *   - leave session_manifest / anomaly receipts and non-gateway surfaces on
 *     their existing behaviour.
 *
 * Benign local fixtures only.
 */
import { describe, it, expect } from "vitest";

import { generateReceipt, signReceipt } from "../src/receipt.js";
import { generateKeypair } from "../src/crypto.js";
import { hashObj } from "../src/hashing.js";
import { verifyReceipt } from "../src/verifier.js";

type R = Record<string, unknown>;

const SAMPLE = "Lunch order: two vegetable wraps and a lemonade";
const ORIGINAL_INPUTS = { tool: "echo", args: { text: SAMPLE } };
const ORIGINAL_OUTPUTS = { content: [{ type: "text", text: SAMPLE }] };

const { privateKey, publicKey } = generateKeypair();

function baseReceipt(overrides: Partial<Parameters<typeof generateReceipt>[0]> = {}): R {
  return generateReceipt({
    correlation_id: "gw-hashesonly01",
    inputs: structuredClone(ORIGINAL_INPUTS),
    outputs: structuredClone(ORIGINAL_OUTPUTS),
    checks: [],
    content_mode: "hashes_only",
    content_mode_source: "local_config",
    enforcementSurface: "gateway",
    invariantsScope: "none",
    agent_identity: { agent_session_id: "session-hashes-only" },
    ...overrides,
  }) as unknown as R;
}

/** Emitter-side strip: digests computed over the original, then containers emptied. */
function stripped(overrides: Partial<Parameters<typeof generateReceipt>[0]> = {}): R {
  const r = baseReceipt(overrides);
  r.inputs = {};
  r.outputs = {};
  return r;
}

const sign = (r: R): R => signReceipt(r, privateKey, "hashes-only-test");

const hasCode = (msgs: string[], code: string) => msgs.some((m) => m.includes(code));
const integrityErrors = (errors: string[]) =>
  errors.filter((e) => /signature|fingerprint|hash mismatch|HASHES_ONLY_/i.test(e));

describe("verifyReceipt -- gateway hashes_only stripped call receipts", () => {
  it("genuine stripped shape: honest original digests, fingerprint + signature verify, diagnostic warning", () => {
    const receipt = sign(stripped());

    // Honest digests of the original content, not of the empty containers.
    expect(receipt.context_hash).toBe(hashObj(ORIGINAL_INPUTS));
    expect(receipt.output_hash).toBe(hashObj(ORIGINAL_OUTPUTS));
    expect(receipt.context_hash).not.toBe(hashObj({}));
    expect(JSON.stringify(receipt)).not.toContain(SAMPLE);

    const result = verifyReceipt(receipt, publicKey);
    expect(result.checks_performed).toContain("signature");
    expect(result.checks_performed).toContain("fingerprint");
    expect(integrityErrors(result.errors)).toEqual([]);
    expect(hasCode(result.warnings, "HASHES_ONLY_CONTENT_OMITTED")).toBe(true);
  });

  it("fingerprint check stays in force: tampered digest is rejected", () => {
    const receipt = stripped();
    receipt.context_hash = "b".repeat(64);
    const result = verifyReceipt(receipt);
    expect(result.errors.some((e) => /fingerprint/i.test(e))).toBe(true);
  });

  it("signature check stays in force: tampered stripped receipt fails Ed25519", () => {
    const receipt = sign(stripped());
    receipt.output_hash = "c".repeat(64);
    const result = verifyReceipt(receipt, publicKey);
    expect(result.errors.some((e) => /signature/i.test(e))).toBe(true);
  });

  it("rejects a malformed digest in the stripped shape", () => {
    const receipt = stripped();
    receipt.output_hash = "not-a-digest";
    const result = verifyReceipt(receipt);
    expect(hasCode(result.errors, "HASHES_ONLY_DIGEST_MALFORMED")).toBe(true);
  });

  it("rejects retained raw payload under a hashes_only claim", () => {
    const receipt = sign(baseReceipt());
    const result = verifyReceipt(receipt, publicKey);
    expect(hasCode(result.errors, "HASHES_ONLY_CLAIM_WITH_CONTENT")).toBe(true);
    expect(hasCode(result.warnings, "HASHES_ONLY_CONTENT_OMITTED")).toBe(false);
  });

  it("rejects partial stripping (outputs retained) and does not exempt the rehash", () => {
    const receipt = baseReceipt();
    receipt.inputs = {};
    const result = verifyReceipt(receipt);
    expect(hasCode(result.errors, "HASHES_ONLY_CLAIM_WITH_CONTENT")).toBe(true);
    expect(result.errors.some((e) => e.includes("context_hash mismatch"))).toBe(true);
  });

  it("empty containers without a hashes_only claim get no exemption", () => {
    const receipt = stripped({ content_mode: "full" });
    const result = verifyReceipt(receipt);
    expect(result.errors.some((e) => e.includes("context_hash mismatch"))).toBe(true);
    expect(hasCode(result.warnings, "HASHES_ONLY_CONTENT_OMITTED")).toBe(false);
  });

  it("legacy session_manifest under hashes_only keeps normal rehash behaviour", () => {
    const receipt = sign(
      baseReceipt({
        correlation_id: "manifest-hashesonly",
        inputs: { query: "session_manifest" },
        outputs: { content: null },
        status: "PASS",
        event_type: "session_manifest",
        extensions: {
          "com.sanna.manifest": { version: "0.1", composition_basis: "static", surfaces: {} },
        },
      }),
    );
    const result = verifyReceipt(receipt, publicKey);
    expect(integrityErrors(result.errors)).toEqual([]);
    expect(hasCode(result.warnings, "HASHES_ONLY_CONTENT_OMITTED")).toBe(false);
  });

  it("non-gateway surfaces keep their existing verdict (rule scoped to gateway call receipts)", () => {
    const receipt = sign(baseReceipt({ enforcementSurface: "middleware" }));
    const result = verifyReceipt(receipt, publicKey);
    expect(integrityErrors(result.errors)).toEqual([]);
  });
});
