/**
 * Historical TypeScript SDK 1.0.0 default tool_version (protocol spec §2.1).
 *
 * The published @sanna-ai/core 1.0.0 wrote tool_version "sanna-ts/1.0.0" on
 * spec_version "1.1" / checks_version "6". The genuine receipt below came from
 * that published package with a test issuer and is verified from its original
 * bytes. The canonical receipt schema admits that spelling on that exact
 * profile only; controls are ordinary unsigned instances at the schema layer.
 *
 * Shared case: sanna tests/test_historical_ts_tool_version.py and
 * sanna-protocol tests/test_historical_tool_version.py.
 */

import { describe, it, expect } from "vitest";
import { createPublicKey } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";

import { verifyReceipt } from "../src/verifier.js";

const FIXTURE = resolve(import.meta.dirname, "fixtures/historical-ts-1.0.0-default-receipt.json");
const KEY = createPublicKey(
  "-----BEGIN PUBLIC KEY-----\n" +
    "MCowBQYDK2VwAyEAvqhjNzqIq3YyMM1MhQLahdHqx3DJEHnJfEHJ1aEVERE=\n" +
    "-----END PUBLIC KEY-----\n",
);
const HISTORICAL = "sanna-ts/1.0.0";

type R = Record<string, unknown>;

// Ordinary cv6 instance (not derived from any signed specimen).
const CV6: R = {
  spec_version: "1.1",
  tool_version: "1.0.0",
  checks_version: "6",
  receipt_id: "4cb75f4c-c071-417b-913a-eab8a2faee8d",
  correlation_id: "sanna-historical-tool-version",
  timestamp: "2026-01-01T00:00:00.000Z",
  inputs: { query: "What is 2 + 2?", context: "Arithmetic." },
  outputs: { response: "4" },
  context_hash: "a".repeat(64),
  output_hash: "b".repeat(64),
  checks: [
    { check_id: "C1", name: "Context Contradiction", passed: true, severity: "info", evidence: null },
  ],
  checks_passed: 1,
  checks_failed: 0,
  status: "PASS",
  receipt_fingerprint: "c".repeat(16),
  full_fingerprint: "c".repeat(64),
};

const CV10: R = {
  ...CV6,
  spec_version: "1.5",
  tool_version: "1.6.0",
  checks_version: "10",
  enforcement_surface: "middleware",
  invariants_scope: "full",
  tool_name: "sanna-ts",
  agent_identity: { agent_session_id: "session-1" },
};

const withFields = (base: R, overrides: R): R => ({ ...structuredClone(base), ...overrides });

type Validate = ((data: unknown) => boolean) & { errors?: unknown[] | null };
let fullSchemaValidate: Validate | null = null;
function fullSchema(): Validate {
  if (!fullSchemaValidate) {
    const schema = JSON.parse(
      readFileSync(resolve(import.meta.dirname, "../../../spec/schemas/receipt.schema.json"), "utf-8"),
    );
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const ajv = new (Ajv2020 as any)({ allErrors: true, strict: false });
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (addFormats as any)(ajv);
    fullSchemaValidate = ajv.compile(schema) as Validate;
  }
  return fullSchemaValidate!;
}
const schemaValid = (r: R) => fullSchema()(r);

describe("historical TypeScript SDK 1.0.0 default receipt", () => {
  const saved = readFileSync(FIXTURE);
  const load = () => JSON.parse(saved.toString("utf-8")) as R;

  it("is the original prefixed-version receipt", () => {
    const text = saved.toString("utf-8");
    expect(text).toContain('"tool_version":"sanna-ts/1.0.0"');
    expect(text).toContain('"spec_version":"1.1"');
    expect(text).toContain('"checks_version":"6"');
  });

  it("verifies with its original signature", () => {
    const result = verifyReceipt(load(), KEY);
    expect(result.errors).toEqual([]);
    expect(result.valid).toBe(true);
    expect(result.checks_performed).toContain("signature");
    expect(readFileSync(FIXTURE).equals(saved)).toBe(true);
  });

  it("passes the complete canonical receipt schema", () => {
    const ok = fullSchema()(load());
    expect(fullSchema().errors ?? []).toEqual([]);
    expect(ok).toBe(true);
  });
});

describe("tool_version profile binding in the canonical receipt schema", () => {
  it("bare control and historical spelling both pass on the historical profile", () => {
    expect(schemaValid(CV6)).toBe(true);
    expect(schemaValid(withFields(CV6, { tool_version: HISTORICAL }))).toBe(true);
  });

  it.each([
    ["1.0", "6"],
    ["1.2", "6"],
    ["1.1", "5"],
    ["1.1", "7"],
  ])("historical spelling rejected on spec %s / cv %s", (spec_version, checks_version) => {
    const bare = withFields(CV6, { spec_version, checks_version });
    expect(schemaValid(bare)).toBe(true);
    expect(schemaValid(withFields(bare, { tool_version: HISTORICAL }))).toBe(false);
  });

  it("historical spelling rejected on the current profile", () => {
    expect(schemaValid(CV10)).toBe(true);
    expect(schemaValid(withFields(CV10, { tool_version: HISTORICAL }))).toBe(false);
    expect(schemaValid(withFields(CV10, { tool_version: HISTORICAL, spec_version: "1.1" }))).toBe(false);
  });

  it.each([
    "sanna-ts/1.1.0",
    "sanna-ts/1.3.0",
    "sanna/1.0.0",
    "sanna-ts/1.0.0 ",
    "SANNA-TS/1.0.0",
    "sanna-ts/1.0",
    "v1.0.0",
    "1.0",
    "",
  ])("other spelling %j still rejected", (tool_version) => {
    expect(schemaValid(withFields(CV6, { tool_version }))).toBe(false);
    expect(schemaValid(withFields(CV10, { tool_version }))).toBe(false);
  });
});
