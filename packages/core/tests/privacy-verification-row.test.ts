/**
 * Receipt privacy verification row (cross-SDK aligned with sanna-repo
 * tests/test_privacy_verification_row.py).
 *
 * 1. Spec 2.11.1 markers are exact ({__redacted__: true, original_hash:
 *    <64 lowercase hex>} and nothing else) in every declared supported slot;
 *    inputs.query is a supported slot (schema inputs.query oneOf RedactionMarker).
 * 2. hashes_only gateway call receipts: the omission must be attributed by the
 *    fingerprint-bound extensions["com.sanna.gateway"].content_omission
 *    declaration, OR (legacy) by a verified trusted receipt signature.
 * 3. Manifest / anomaly receipts: genuinely protected names need no call
 *    marker; anomaly inputs.query must carry the treated name; under
 *    redacted / hashes_only they must not retain attempted arguments or
 *    outputs (event-specific check, single-receipt and receipt-set).
 *
 * Benign local fixtures only.
 */
import { createHash } from "node:crypto";

import { describe, it, expect } from "vitest";

import { generateReceipt, signReceipt } from "../src/receipt.js";
import { generateKeypair } from "../src/crypto.js";
import { hashContent, hashObj } from "../src/hashing.js";
import { checkGatewayRedactionMarkersCorrect, verifyReceipt, verifyReceiptSet } from "../src/verifier.js";
import { redactAttemptedField } from "../src/anomaly.js";
import type { Check } from "../src/types.js";
import {
  anomalyQueryIsTreated,
  isExactRedactionMarker,
  verifyInvocationAnomalyReceipt,
  verifySessionManifestReceipt,
} from "../src/verifier-manifest.js";

type R = Record<string, unknown>;

const sha = (s: string) => createHash("sha256").update(s, "utf-8").digest("hex");
const H = sha("Please water the office plants on Tuesday.");
const H2 = sha("Reminder noted for Tuesday.");
const M = { __redacted__: true, original_hash: H };
const M2 = { __redacted__: true, original_hash: H2 };
const CODE = "REDACTION_CLAIM_WITHOUT_MARKER:";

const OMISSION = {
  content_mode: "hashes_only",
  omitted_paths: ["inputs", "outputs"],
  retained_digests: ["context_hash", "output_hash"],
  independently_rehashable: false,
};

const allCoded = (errors: string[]) => errors.length > 0 && errors.every((e) => e.startsWith(CODE));

function redacted(inputs: R, outputs: R, fields?: string[], mode = "redacted"): R {
  const r: R = { content_mode: mode, content_mode_source: "local_config", inputs, outputs };
  if (fields !== undefined) r.redacted_fields = fields;
  return r;
}

// ── 1. Exact two-field markers ─────────────────────────────────────────

describe("exact spec 2.11.1 marker shape", () => {
  it.each([
    ["two-field", M, true],
    ["key order irrelevant", { original_hash: H, __redacted__: true }, true],
    ["extra key", { ...M, note: "extra" }, false],
    ["extra original_value", { ...M, original_value: "Tuesday" }, false],
    ["missing hash", { __redacted__: true }, false],
    ["non-boolean flag", { __redacted__: 1, original_hash: H }, false],
    ["uppercase hash", { __redacted__: true, original_hash: H.toUpperCase() }, false],
    ["trailing newline", { __redacted__: true, original_hash: `${H}\n` }, false],
    ["array", [M], false],
    ["string", "<redacted>", false],
  ])("%s", (_label, value, expected) => {
    expect(isExactRedactionMarker(value)).toBe(expected);
  });

  it.each([
    ["ts-args", redacted({ tool: "echo", args: { ...M, x: 1 } }, { content: M2 }, ["inputs.args", "outputs.content"])],
    ["ts-content", redacted({ tool: "echo", args: M }, { content: { ...M2, extra: true } }, ["inputs.args", "outputs.content"])],
    ["py-context", redacted({ context: { ...M, x: 1 } }, { response: M2 }, ["inputs.context", "outputs.response"])],
    ["query", redacted({ query: { ...M, x: 1 } }, { response: null }, ["inputs.query"])],
    ["legacy-no-metadata", redacted({ context: { ...M, x: 1 } }, { response: M2 })],
  ])("rejects an extra-key marker in a declared slot (%s)", (_label, receipt) => {
    const errors = checkGatewayRedactionMarkersCorrect(receipt);
    expect(allCoded(errors)).toBe(true);
    expect(errors.some((e) => e.includes("valid (exact two-field)") || e.includes("malformed"))).toBe(true);
  });

  it("TS gateway producer shape still accepted", () => {
    expect(
      checkGatewayRedactionMarkersCorrect(
        redacted({ tool: "echo", args: M }, { content: M2 }, ["inputs.args", "outputs.content"]),
      ),
    ).toEqual([]);
  });

  it("Python legacy producer shape still accepted (with and without metadata)", () => {
    expect(checkGatewayRedactionMarkersCorrect(redacted({ query: "q", context: M }, { response: M2 }))).toEqual([]);
    expect(
      checkGatewayRedactionMarkersCorrect(
        redacted({ query: "q", context: M }, { response: M2 }, ["inputs.context", "outputs.response"]),
      ),
    ).toEqual([]);
  });
});

describe("inputs.query is a supported declared slot", () => {
  it("accepts a declared query marker", () => {
    expect(
      checkGatewayRedactionMarkersCorrect(redacted({ query: M, context: null }, { response: null }, ["inputs.query"])),
    ).toEqual([]);
  });

  it("accepts query declared alongside context", () => {
    expect(
      checkGatewayRedactionMarkersCorrect(
        redacted({ query: M, context: M2 }, { response: "Noted." }, ["inputs.context", "inputs.query"]),
      ),
    ).toEqual([]);
  });

  it("rejects a declared raw query", () => {
    const errors = checkGatewayRedactionMarkersCorrect(
      redacted({ query: "what is on Tuesday?", context: M }, { response: null }, ["inputs.context", "inputs.query"]),
    );
    expect(errors.some((e) => e.includes("inputs.query"))).toBe(true);
  });

  it("rejects a query marker under content_mode=full", () => {
    const errors = checkGatewayRedactionMarkersCorrect(
      redacted({ query: M }, { response: null }, ["inputs.query"], "full"),
    );
    expect(allCoded(errors)).toBe(true);
  });

  it("still rejects an unknown slot", () => {
    const errors = checkGatewayRedactionMarkersCorrect(redacted({ prompt: M }, { response: null }, ["inputs.prompt"]));
    expect(errors.some((e) => e.includes("'inputs.prompt'") && e.includes("known redactable slot"))).toBe(true);
  });
});

// ── 2. hashes_only attribution (end to end) ───────────────────────────

const { privateKey, publicKey } = generateKeypair();
const other = generateKeypair();

const ORIGINAL_INPUTS = { tool: "echo", args: { text: "water the plants" } };
const ORIGINAL_OUTPUTS = { content: [{ type: "text", text: "Noted." }] };

/** Mirror the TS gateway emitter: digest the original content, then strip. */
function strippedCall(opts: { declaration?: unknown; omitDeclaration?: boolean } = {}): R {
  const gw: R = { server_name: "garden-notes" };
  if (!opts.omitDeclaration) gw.content_omission = structuredClone(opts.declaration === undefined ? OMISSION : opts.declaration);
  const r = generateReceipt({
    correlation_id: "gw-privacyrow01",
    inputs: structuredClone(ORIGINAL_INPUTS),
    outputs: structuredClone(ORIGINAL_OUTPUTS),
    checks: [],
    content_mode: "hashes_only",
    content_mode_source: "local_config",
    enforcementSurface: "gateway",
    invariantsScope: "none",
    agent_identity: { agent_session_id: "privacy-row-session" },
    extensions: { "com.sanna.gateway": gw },
  }) as unknown as R;
  expect(r.context_hash).not.toBe(hashObj({}));
  r.inputs = {};
  r.outputs = {};
  return r;
}

const sign = (r: R): R => signReceipt(r, privateKey, "privacy-row-test");
const has = (msgs: string[], code: string) => msgs.some((m) => m.includes(code));

describe("hashes_only omission attribution", () => {
  it("declared, unsigned: valid; digests reported as not recomputed", () => {
    const result = verifyReceipt(strippedCall());
    expect(result.errors).toEqual([]);
    expect(has(result.warnings, "HASHES_ONLY_CONTENT_OMITTED")).toBe(true);
    expect(has(result.warnings, "HASHES_ONLY_OMISSION_DECLARED")).toBe(true);
  });

  it("declared, signed with trusted key: valid", () => {
    const result = verifyReceipt(sign(strippedCall()), publicKey);
    expect(result.errors).toEqual([]);
  });

  it("declaration is fingerprint-bound (added after emission -> fingerprint mismatch)", () => {
    const r = strippedCall({ omitDeclaration: true });
    ((r.extensions as R)["com.sanna.gateway"] as R).content_omission = structuredClone(OMISSION);
    const result = verifyReceipt(r);
    expect(result.errors.some((e) => /fingerprint mismatch/i.test(e))).toBe(true);
  });

  it("legacy (no declaration), signed + verified trusted key: valid with legacy warning", () => {
    const result = verifyReceipt(sign(strippedCall({ omitDeclaration: true })), publicKey);
    expect(result.errors).toEqual([]);
    expect(has(result.warnings, "HASHES_ONLY_LEGACY_SIGNED")).toBe(true);
    expect(has(result.warnings, "HASHES_ONLY_CONTENT_OMITTED")).toBe(true);
  });

  it("legacy, signed but no key supplied: unattested", () => {
    const result = verifyReceipt(sign(strippedCall({ omitDeclaration: true })));
    expect(has(result.errors, "HASHES_ONLY_OMISSION_UNATTESTED")).toBe(true);
  });

  it("legacy, unsigned: unattested", () => {
    const result = verifyReceipt(strippedCall({ omitDeclaration: true }));
    expect(has(result.errors, "HASHES_ONLY_OMISSION_UNATTESTED")).toBe(true);
  });

  it("legacy, signed but verified against an untrusted key: unattested", () => {
    const result = verifyReceipt(sign(strippedCall({ omitDeclaration: true })), other.publicKey);
    expect(has(result.errors, "HASHES_ONLY_OMISSION_UNATTESTED")).toBe(true);
  });

  it.each([
    ["rehashable-true", { ...OMISSION, independently_rehashable: true }],
    ["rehashable-int", { ...OMISSION, independently_rehashable: 0 }],
    ["mode", { ...OMISSION, content_mode: "redacted" }],
    ["paths", { ...OMISSION, omitted_paths: ["inputs"] }],
    ["digest-order", { ...OMISSION, retained_digests: ["output_hash", "context_hash"] }],
    ["extra-key", { ...OMISSION, note: "extra" }],
    ["null", null],
    ["string", "hashes_only"],
  ])("malformed declaration rejected even when signed (%s)", (_label, bad) => {
    const result = verifyReceipt(sign(strippedCall({ declaration: bad })), publicKey);
    expect(has(result.errors, "HASHES_ONLY_OMISSION_DECLARATION_MALFORMED")).toBe(true);
  });

  it("declaration on a non-hashes_only receipt is a mismatch", () => {
    const r = strippedCall();
    r.content_mode = "full";
    const result = verifyReceipt(r);
    expect(has(result.errors, "HASHES_ONLY_OMISSION_DECLARATION_MISMATCH")).toBe(true);
  });

  it("ordinary full-content receipts are untouched", () => {
    const r = generateReceipt({
      correlation_id: "gw-privacyrow02",
      inputs: structuredClone(ORIGINAL_INPUTS),
      outputs: structuredClone(ORIGINAL_OUTPUTS),
      checks: [],
      content_mode: "full",
      content_mode_source: "local_config",
      enforcementSurface: "gateway",
      invariantsScope: "none",
      agent_identity: { agent_session_id: "privacy-row-session" },
    }) as unknown as R;
    const result = verifyReceipt(r);
    expect(result.errors.filter((e) => e.includes("HASHES_ONLY_"))).toEqual([]);
  });
});

// ── 3. Manifest / anomaly event privacy ───────────────────────────────

const PY_MANIFEST: R = {
  event_type: "session_manifest",
  content_mode: "redacted",
  inputs: { query: "session_manifest", context: null },
  outputs: { response: null },
};
const TS_MANIFEST: R = {
  event_type: "session_manifest",
  content_mode: "redacted",
  inputs: { query: "session_manifest" },
  outputs: { content: null },
};

describe("name-treated events and call markers", () => {
  it.each([["py", PY_MANIFEST], ["ts", TS_MANIFEST]])("protected %s manifest needs no call marker", (_l, r) => {
    expect(checkGatewayRedactionMarkersCorrect(structuredClone(r))).toEqual([]);
  });

  it("manifest with call content keeps the marker rule", () => {
    const r = structuredClone(PY_MANIFEST);
    (r.inputs as R).context = "delete_records, read_notes";
    expect(allCoded(checkGatewayRedactionMarkersCorrect(r))).toBe(true);
  });

  it("manifest with an unexpected query keeps the marker rule", () => {
    const r = structuredClone(TS_MANIFEST);
    (r.inputs as R).query = "delete_records";
    expect(allCoded(checkGatewayRedactionMarkersCorrect(r))).toBe(true);
  });
});

function anomaly(
  eventType: string,
  field: string,
  prefix: string,
  mode: string | null,
  queryName?: string,
): R {
  const name = "water_plants";
  const treated = mode === "redacted" ? "<redacted>" : mode === "hashes_only" ? hashContent(name) : name;
  return {
    event_type: eventType,
    content_mode: mode,
    content_mode_source: "local_config",
    inputs: { query: `${prefix}${queryName ?? treated}` },
    outputs: { response: "" },
    extensions: { "com.sanna.anomaly": { [field]: treated, suppression_basis: "session_manifest" } },
  };
}

const VARIANTS: Array<[string, string, string]> = [
  ["invocation_anomaly", "attempted_tool", "tools/call name="],
  ["cli_invocation_anomaly", "attempted_command", "subprocess name="],
  ["api_invocation_anomaly", "attempted_endpoint", "http endpoint="],
  ["api_invocation_anomaly", "attempted_endpoint", "api endpoint="],
];
const markerChecks = (r: R) =>
  verifyInvocationAnomalyReceipt(r, null).filter((c) => c.name === "redaction_markers_correct");

describe("anomaly inputs.query name treatment", () => {
  for (const mode of ["redacted", "hashes_only"]) {
    it.each(VARIANTS)(`${mode}: treated %s query (%s, '%s') passes`, (eventType, field, prefix) => {
      const r = anomaly(eventType, field, prefix, mode);
      expect(anomalyQueryIsTreated(r)).toBe(true);
      expect(markerChecks(r).every((c) => c.status === "PASS")).toBe(true);
      if (mode === "redacted") expect(checkGatewayRedactionMarkersCorrect(r)).toEqual([]);
    });

    it.each(VARIANTS)(`${mode}: cleartext %s query (%s, '%s') fails`, (eventType, field, prefix) => {
      const r = anomaly(eventType, field, prefix, mode, "water_plants");
      expect(anomalyQueryIsTreated(r)).toBe(false);
      expect(markerChecks(r).some((c) => c.status === "FAIL" && c.message.includes("inputs.query"))).toBe(true);
    });
  }

  it("query must match the extension value", () => {
    const r = anomaly("invocation_anomaly", "attempted_tool", "tools/call name=", "hashes_only", hashContent("some_other_tool"));
    expect(anomalyQueryIsTreated(r)).toBe(false);
  });

  it.each([[null], [""], [M]])("absent / empty / exact-marker query is fine (%j)", (q) => {
    const r = anomaly("invocation_anomaly", "attempted_tool", "tools/call name=", "redacted");
    (r.inputs as R).query = q;
    expect(anomalyQueryIsTreated(r)).toBe(true);
  });

  it("extra-key marker query is not treated", () => {
    const r = anomaly("invocation_anomaly", "attempted_tool", "tools/call name=", "redacted");
    (r.inputs as R).query = { ...M, x: 1 };
    expect(anomalyQueryIsTreated(r)).toBe(false);
  });

  it("anomaly carrying raw arguments in inputs.context keeps the marker rule", () => {
    const r = anomaly("invocation_anomaly", "attempted_tool", "tools/call name=", "redacted");
    (r.inputs as R).context = "{'text': 'water the plants'}";
    expect(allCoded(checkGatewayRedactionMarkersCorrect(r))).toBe(true);
  });

  it.each([["full"], [null]])("content_mode=%s leaves the query unconstrained", (mode) => {
    const r = anomaly("invocation_anomaly", "attempted_tool", "tools/call name=", mode);
    expect(anomalyQueryIsTreated(r)).toBe(true);
    expect(markerChecks(r)).toEqual([]);
  });
});

// ── 3b. Protected events must not retain call content ─────────────────

const RAW_ARGS = "{'text': 'water the plants on Tuesday'}";
const RETAINS = "retains call content at";
const PROTECTED_MODES = ["redacted", "hashes_only"] as const;

const retainedFails = (checks: Check[]) =>
  checks.filter((c) => c.name === "redaction_markers_correct" && c.status === "FAIL" && c.message.includes(RETAINS));
const retainedPaths = (checks: Check[]) =>
  retainedFails(checks).map((c) => c.message.split(RETAINS)[1].trim().split(/\s+/)[0]);

function protectedManifest(mode: string, inputs: R, outputs: R): R {
  return {
    event_type: "session_manifest",
    content_mode: mode,
    enforcement_surface: "gateway",
    constitution_ref: { policy_hash: H },
    inputs,
    outputs,
    extensions: {
      "com.sanna.manifest": {
        version: "0.1",
        composition_basis: "static",
        surfaces: { mcp: { tools_delivered: [], tools_suppressed: [] } },
      },
    },
  };
}

describe("protected events must not retain call content", () => {
  for (const mode of PROTECTED_MODES) {
    it.each(VARIANTS)(`${mode}: %s retaining attempted arguments fails (%s, '%s')`, (eventType, field, prefix) => {
      const r = anomaly(eventType, field, prefix, mode);
      (r.inputs as R).context = RAW_ARGS;
      expect(anomalyQueryIsTreated(r)).toBe(true);
      const fails = retainedFails(verifyInvocationAnomalyReceipt(r, null));
      expect(retainedPaths(fails)).toEqual(["inputs.context"]);
      expect(fails[0].message).toContain(`content_mode=${mode}`);
      expect(fails[0].message).not.toContain("water the plants");
    });

    it.each([
      ["py-response", "outputs", "response", "Unknown tool: water_plants"],
      ["ts-content", "outputs", "content", [{ type: "text", text: "watered" }]],
      ["ts-args", "inputs", "args", { text: "water the plants" }],
      ["object-context", "inputs", "context", { text: "water the plants" }],
      ["fake-marker", "inputs", "context", { ...M, x: 1 }],
    ])(`${mode}: retained payload (%s) fails`, (_l, section, key, value) => {
      const r = anomaly("invocation_anomaly", "attempted_tool", "tools/call name=", mode);
      (r[section as string] as R)[key as string] = structuredClone(value);
      expect(retainedPaths(verifyInvocationAnomalyReceipt(r, null))).toContain(`${section}.${key}`);
    });

    it(`${mode}: raw duplicate query and retained arguments are both reported`, () => {
      const r = anomaly("invocation_anomaly", "attempted_tool", "tools/call name=", mode, "water_plants");
      (r.inputs as R).context = RAW_ARGS;
      const fails = markerChecks(r).filter((c) => c.status === "FAIL");
      expect(fails.some((c) => c.message.includes("inputs.query"))).toBe(true);
      expect(fails.some((c) => c.message.includes(`${RETAINS} inputs.context`))).toBe(true);
    });

    it.each([
      ["py-context", { query: "session_manifest", context: "delete_records, read_notes" }, { response: null }, "inputs.context"],
      ["ts-content", { query: "session_manifest" }, { content: "delete_records" }, "outputs.content"],
      ["query", { query: "delete_records" }, { content: null }, "inputs.query"],
    ])(`${mode}: manifest retaining content (%s) fails`, (_l, inputs, outputs, path) => {
      expect(retainedPaths(verifySessionManifestReceipt(protectedManifest(mode, inputs, outputs)))).toEqual([path]);
    });

    // Genuine emitter shapes (Python gateway/CLI/HTTP, TS gateway/CLI/HTTP) must pass.
    for (const [label, inputsExtra, outputs] of [
      ["python", { context: null }, { response: null }],
      ["ts-gateway", {}, { response: "" }],
      ["ts-interceptor", {}, { content: null }],
      ["markers (wire-compatible hashes)", { context: M }, { response: M2 }],
    ] as const) {
      it.each(VARIANTS)(`${mode}: genuine ${label} %s shape passes (%s, '%s')`, (eventType, field, prefix) => {
        const r = anomaly(eventType, field, prefix, mode);
        Object.assign(r.inputs as R, structuredClone(inputsExtra));
        r.outputs = structuredClone(outputs);
        for (const form of [r, JSON.parse(JSON.stringify(r)) as R]) {
          expect(markerChecks(form).map((c) => c.status)).toEqual(["PASS"]);
          if (mode === "redacted") expect(checkGatewayRedactionMarkersCorrect(form)).toEqual([]);
        }
      });
    }

    it.each([
      ["python", { query: "session_manifest", context: null }, { response: null }],
      ["ts-gateway", { query: "session_manifest" }, { content: null }],
      ["ts-interceptor", { query: "session_manifest" }, { response: "" }],
    ])(`${mode}: genuine %s manifest shape passes`, (_l, inputs, outputs) => {
      const r = protectedManifest(mode, inputs, outputs);
      const statuses = verifySessionManifestReceipt(r)
        .filter((c) => c.name === "redaction_markers_correct")
        .map((c) => c.status);
      expect(statuses).toEqual(["PASS"]);
      if (mode === "redacted") expect(checkGatewayRedactionMarkersCorrect(r)).toEqual([]);
    });
  }

  it("full mode keeps raw arguments (quoted and hash-looking values included)", () => {
    const r = anomaly("invocation_anomaly", "attempted_tool", "tools/call name=", "full");
    (r.inputs as R).context = `{'text': "it's Tuesday", 'sha': '${H}'}`;
    r.outputs = { response: null };
    expect(markerChecks(r)).toEqual([]);
    expect(checkGatewayRedactionMarkersCorrect(r)).toEqual([]);
  });

  it("ordinary call with quoted / hash values is unchanged", () => {
    const r = redacted({ query: `look up "${H}"`, context: M }, { response: M2 }, ["inputs.context", "outputs.response"]);
    r.event_type = "invocation_allowed";
    expect(checkGatewayRedactionMarkersCorrect(r)).toEqual([]);
  });
});

// Receipt-set verification: same verdict, each per-receipt failure counted once.

type ReceiptParams = Parameters<typeof generateReceipt>[0];

function builtPair(mode: string, context: string | null): { manifest: R; anomaly: R } {
  const common = {
    checks: [],
    content_mode: mode,
    content_mode_source: "local_config",
    enforcementSurface: "gateway",
    agent_identity: { agent_session_id: "privacy-row-session" },
  };
  const manifest = generateReceipt({
    ...common,
    correlation_id: "manifest-privrow01",
    inputs: { query: "session_manifest" },
    outputs: { content: null },
    status: "PASS",
    invariantsScope: "none",
    event_type: "session_manifest",
    extensions: {
      "com.sanna.manifest": {
        version: "0.1",
        composition_basis: "static",
        surfaces: { mcp: { tools_delivered: [], tools_suppressed: [] } },
      },
    },
  } as ReceiptParams) as unknown as R;
  const treated = redactAttemptedField("water_plants", mode);
  const inputs: R = { query: `tools/call name=${treated}` };
  if (context !== null) inputs.context = context;
  const anomalyReceipt = generateReceipt({
    ...common,
    correlation_id: "anomaly-privrow01",
    inputs,
    outputs: { response: "" },
    status: "FAIL",
    invariantsScope: "authority_only",
    event_type: "invocation_anomaly",
    parent_receipts: [manifest.full_fingerprint as string],
    enforcement: {
      action: "halted",
      reason: "tool_suppressed_by_constitution",
      failed_checks: [],
      enforcement_mode: "halt",
      timestamp: new Date().toISOString(),
    },
    extensions: { "com.sanna.anomaly": { attempted_tool: treated, suppression_basis: "session_manifest" } },
  } as ReceiptParams) as unknown as R;
  return { manifest, anomaly: anomalyReceipt };
}

describe("receipt-set verification of protected events", () => {
  it.each(PROTECTED_MODES)("%s: retained arguments rejected, counted once", (mode) => {
    const { manifest, anomaly: a } = builtPair(mode, RAW_ARGS);
    const single = verifyReceipt(a);
    const result = verifyReceiptSet([manifest, a])[String(a.receipt_id)];
    for (const r of [single, result]) {
      expect(r.valid).toBe(false);
      expect(r.errors.filter((e) => e.includes(RETAINS) && e.includes("inputs.context"))).toHaveLength(1);
    }
    const markers = (result.checks ?? []).filter((c) => c.name === "redaction_markers_correct");
    expect(markers.map((c) => c.status)).toEqual(["FAIL"]);
    expect((result.checks ?? []).filter((c) => c.name === "anomaly_event_type_in_valid_set")).toHaveLength(1);
  });

  it.each(PROTECTED_MODES)("%s: honest protected pair has no privacy failure", (mode) => {
    const { manifest, anomaly: a } = builtPair(mode, null);
    const result = verifyReceiptSet([manifest, a])[String(a.receipt_id)];
    expect(result.errors.filter((e) => e.includes(RETAINS) || e.includes("inputs.query"))).toEqual([]);
    const status = Object.fromEntries((result.checks ?? []).map((c) => [c.name, c.status]));
    expect(status.redaction_markers_correct).toBe("PASS");
    expect(status.anomaly_parent_receipts_resolves_to_session_manifest).toBe("PASS");
  });
});
