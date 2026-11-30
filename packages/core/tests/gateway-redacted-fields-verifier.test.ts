/**
 * Gateway receipt privacy: verifier support for declared redacted_fields.
 *
 * The TS gateway emits tool-call content at inputs.args / outputs.content
 * (not inputs.context / outputs.response). When gateway redaction places
 * spec section 2.11.1 markers there, it declares the marker-bearing paths in
 * `redacted_fields` (spec section 2.11.2). checkGatewayRedactionMarkersCorrect
 * must:
 *   - accept content_mode='redacted' when every declared path holds a valid
 *     marker (even if inputs.context / outputs.response are absent);
 *   - reject a declared path that does not hold a valid marker;
 *   - reject undeclared markers at gateway paths (claim must be explicit);
 *   - reject content_mode='full' when declared paths hold markers;
 *   - leave the legacy inputs.context / outputs.response behaviour unchanged.
 *
 * Benign local fixtures only: ordinary sample text, no network.
 */
import { describe, it, expect } from "vitest";

import { makeRedactionMarker, stringifyPythonEquivalent } from "../src/redaction.js";
import { checkGatewayRedactionMarkersCorrect } from "../src/verifier.js";

const SAMPLE_ARGS = { text: "Please water the office plants on Tuesday." };
const SAMPLE_CONTENT = [{ type: "text", text: "Reminder noted for Tuesday." }];

const ARGS_MARKER = makeRedactionMarker(stringifyPythonEquivalent(SAMPLE_ARGS));
const CONTENT_MARKER = makeRedactionMarker(stringifyPythonEquivalent(SAMPLE_CONTENT));

function codes(errors: string[]): boolean {
  return errors.length > 0 && errors.every((e) => e.startsWith("REDACTION_CLAIM_WITHOUT_MARKER"));
}

describe("checkGatewayRedactionMarkersCorrect -- declared gateway redacted_fields", () => {
  it("accepts content_mode=redacted with both gateway paths declared and marked", () => {
    const receipt = {
      content_mode: "redacted",
      content_mode_source: "local_config",
      inputs: { tool: "echo", args: ARGS_MARKER },
      outputs: { content: CONTENT_MARKER },
      redacted_fields: ["inputs.args", "outputs.content"],
    };
    expect(checkGatewayRedactionMarkersCorrect(receipt)).toEqual([]);
  });

  it("accepts selective redaction (arguments only) with raw outputs.content", () => {
    const receipt = {
      content_mode: "redacted",
      content_mode_source: "local_config",
      inputs: { tool: "echo", args: ARGS_MARKER },
      outputs: { content: SAMPLE_CONTENT },
      redacted_fields: ["inputs.args"],
    };
    expect(checkGatewayRedactionMarkersCorrect(receipt)).toEqual([]);
  });

  it("accepts selective redaction (result_text only) with raw inputs.args", () => {
    const receipt = {
      content_mode: "redacted",
      content_mode_source: "local_config",
      inputs: { tool: "echo", args: SAMPLE_ARGS },
      outputs: { content: CONTENT_MARKER },
      redacted_fields: ["outputs.content"],
    };
    expect(checkGatewayRedactionMarkersCorrect(receipt)).toEqual([]);
  });

  it("rejects a declared path whose value is raw (claim without marker)", () => {
    const receipt = {
      content_mode: "redacted",
      content_mode_source: "local_config",
      inputs: { tool: "echo", args: ARGS_MARKER },
      outputs: { content: SAMPLE_CONTENT },
      redacted_fields: ["inputs.args", "outputs.content"],
    };
    const errors = checkGatewayRedactionMarkersCorrect(receipt);
    expect(codes(errors)).toBe(true);
    expect(errors.some((e) => e.includes("outputs.content"))).toBe(true);
  });

  it("rejects a declared path holding a malformed marker", () => {
    const receipt = {
      content_mode: "redacted",
      content_mode_source: "local_config",
      inputs: { tool: "echo", args: { __redacted__: true, original_hash: "not-hex" } },
      outputs: { content: null },
      redacted_fields: ["inputs.args"],
    };
    const errors = checkGatewayRedactionMarkersCorrect(receipt);
    expect(codes(errors)).toBe(true);
    expect(errors.some((e) => e.includes("inputs.args"))).toBe(true);
  });

  it("rejects content_mode=redacted when markers exist only at undeclared gateway paths", () => {
    const receipt = {
      content_mode: "redacted",
      content_mode_source: "local_config",
      inputs: { tool: "echo", args: ARGS_MARKER },
      outputs: { content: CONTENT_MARKER },
    };
    expect(codes(checkGatewayRedactionMarkersCorrect(receipt))).toBe(true);
  });

  it("rejects declared paths outside inputs.* / outputs.*", () => {
    const receipt = {
      content_mode: "redacted",
      content_mode_source: "local_config",
      inputs: { tool: "echo", args: ARGS_MARKER },
      outputs: { content: null },
      redacted_fields: ["inputs.args", "extensions.com.sanna.gateway"],
    };
    const errors = checkGatewayRedactionMarkersCorrect(receipt);
    expect(codes(errors)).toBe(true);
    expect(errors.some((e) => e.includes("extensions.com.sanna.gateway"))).toBe(true);
  });

  it("rejects an unrelated inputs/outputs path even when it holds a valid marker (sole claim)", () => {
    // Only inputs.context / outputs.response / inputs.args / outputs.content
    // may establish redaction; an arbitrary slot must not.
    const receipt = {
      content_mode: "redacted",
      content_mode_source: "local_config",
      inputs: { tool: "echo", args: SAMPLE_ARGS, note: ARGS_MARKER },
      outputs: { content: SAMPLE_CONTENT, summary: CONTENT_MARKER },
      redacted_fields: ["inputs.note", "outputs.summary"],
    };
    const errors = checkGatewayRedactionMarkersCorrect(receipt);
    expect(codes(errors)).toBe(true);
    expect(errors.some((e) => e.includes("content_mode='redacted' is claimed"))).toBe(true);
    expect(errors.some((e) => e.includes("'inputs.note'") && e.includes("known redactable slot"))).toBe(true);
    expect(errors.some((e) => e.includes("'outputs.summary'") && e.includes("known redactable slot"))).toBe(true);
  });

  it("rejects an unrelated declared path alongside a valid known slot", () => {
    const receipt = {
      content_mode: "redacted",
      content_mode_source: "local_config",
      inputs: { tool: "echo", args: ARGS_MARKER, note: ARGS_MARKER },
      outputs: { content: SAMPLE_CONTENT },
      redacted_fields: ["inputs.args", "inputs.note"],
    };
    const errors = checkGatewayRedactionMarkersCorrect(receipt);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toContain("'inputs.note'");
  });

  it("rejects content_mode=full when declared gateway paths hold markers", () => {
    const receipt = {
      content_mode: "full",
      content_mode_source: "local_config",
      inputs: { tool: "echo", args: ARGS_MARKER },
      outputs: { content: SAMPLE_CONTENT },
      redacted_fields: ["inputs.args"],
    };
    expect(codes(checkGatewayRedactionMarkersCorrect(receipt))).toBe(true);
  });

  it("does not treat marker-shaped raw args as a claim under content_mode=full (no redacted_fields)", () => {
    // Raw semantics: an agent may send arbitrary argument objects. Without a
    // redacted_fields declaration the verifier must not reinterpret raw
    // gateway args as a redaction claim.
    const receipt = {
      content_mode: "full",
      content_mode_source: "local_config",
      inputs: { tool: "echo", args: ARGS_MARKER },
      outputs: { content: SAMPLE_CONTENT },
    };
    expect(checkGatewayRedactionMarkersCorrect(receipt)).toEqual([]);
  });

  it("session_manifest under content_mode=redacted is not held to the call-content marker rule", () => {
    // Spec 2.14: manifest content_mode governs NAME treatment inside
    // com.sanna.manifest (validated by verifySessionManifestReceipt), not
    // spec 2.11.1 call-content markers. A correctly name-treated manifest
    // carries no 2.11.1 markers and must not be rejected for that.
    const receipt = {
      event_type: "session_manifest",
      content_mode: "redacted",
      content_mode_source: "local_config",
      inputs: { query: "session_manifest" },
      outputs: { content: null },
    };
    expect(checkGatewayRedactionMarkersCorrect(receipt)).toEqual([]);
  });

  it("invocation_anomaly under content_mode=redacted is not held to the call-content marker rule", () => {
    const receipt = {
      event_type: "invocation_anomaly",
      content_mode: "redacted",
      content_mode_source: "local_config",
      inputs: { query: "tools/call name=<redacted>" },
      outputs: { response: "" },
    };
    expect(checkGatewayRedactionMarkersCorrect(receipt)).toEqual([]);
  });

  it("session_manifest declaring redacted_fields is still checked", () => {
    const receipt = {
      event_type: "session_manifest",
      content_mode: "redacted",
      content_mode_source: "local_config",
      inputs: { query: "session_manifest" },
      outputs: { content: null },
      redacted_fields: ["outputs.content"],
    };
    expect(codes(checkGatewayRedactionMarkersCorrect(receipt))).toBe(true);
  });

  it("legacy call receipt claiming redacted with no markers is still rejected", () => {
    const receipt = {
      content_mode: "redacted",
      content_mode_source: "local_config",
      inputs: { context: "raw text" },
      outputs: { response: "raw text" },
    };
    expect(codes(checkGatewayRedactionMarkersCorrect(receipt))).toBe(true);
  });

  it("legacy inputs.context / outputs.response receipts remain accepted", () => {
    const receipt = {
      content_mode: "redacted",
      content_mode_source: "local_config",
      inputs: { context: makeRedactionMarker("Hello, world") },
      outputs: { response: makeRedactionMarker("Goodbye, world") },
      redacted_fields: ["inputs.context", "outputs.response"],
    };
    expect(checkGatewayRedactionMarkersCorrect(receipt)).toEqual([]);
  });
});
