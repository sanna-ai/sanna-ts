/**
 * `sanna verify --strict` / `sanna-verify --strict` (shared runVerify) pass
 * strict to core: the full pinned receipt schema applies on the strict path
 * only. Both bins share runVerify; sanna-verify-bin.test.ts proves the
 * dedicated bin matches `sanna verify` output and exit status.
 */

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { copyFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";

import { generateKeypair, exportPublicKeyPem } from "../../core/src/crypto.js";
import { generateReceipt, signReceipt } from "../../core/src/receipt.js";

type R = Record<string, unknown>;
interface Out {
  valid: boolean;
  receipt_valid: boolean;
  errors: string[];
  checks_performed: string[];
}

async function capture(fn: () => Promise<void>): Promise<{ parsed: Out; exitCode: number }> {
  const logs: string[] = [];
  const origLog = console.log;
  const origErr = console.error;
  console.log = (...a: unknown[]) => logs.push(a.join(" "));
  console.error = () => {};
  process.exitCode = 0;
  try {
    await fn();
  } finally {
    console.log = origLog;
    console.error = origErr;
  }
  const exitCode = Number(process.exitCode ?? 0);
  process.exitCode = 0;
  return { parsed: JSON.parse(logs.join("\n")) as Out, exitCode };
}

describe("verify --strict applies the full pinned receipt schema", () => {
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "sanna-cli-strict-schema-"));
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  async function run(receiptPath: string, pubPath: string, strict: boolean) {
    const { runVerify } = await import("../src/commands/verify.js");
    return capture(() => runVerify(receiptPath, { publicKey: pubPath, strict, format: "json" }));
  }

  it("accepts the saved original signed TypeScript gateway receipt", async () => {
    const receiptPath = join(dir, "gateway.json");
    copyFileSync(
      resolve(import.meta.dirname, "../../core/tests/fixtures/ts-gateway-historical-triad-receipt.json"),
      receiptPath,
    );
    const pubPath = join(dir, "gateway.pub");
    writeFileSync(
      pubPath,
      "-----BEGIN PUBLIC KEY-----\n" +
        "MCowBQYDK2VwAyEAKdfhNSFoMtm35R76aEEe4E+JGBL4IjBwGHo8g/ZAxeE=\n" +
        "-----END PUBLIC KEY-----\n",
    );
    const { parsed, exitCode } = await run(receiptPath, pubPath, true);
    expect(parsed.errors).toEqual([]);
    expect(parsed.valid).toBe(true);
    expect(parsed.receipt_valid).toBe(true);
    expect(parsed.checks_performed).toContain("gateway_triad");
    expect(exitCode).toBe(0);
  });

  it("requires schema fields only on the strict path", async () => {
    const kp = generateKeypair("cli-strict-schema");
    const pubPath = join(dir, "k.pub");
    writeFileSync(pubPath, exportPublicKeyPem(kp.publicKey));
    // Ordinary SDK receipt whose check omits CheckResult.name (required by
    // the pinned schema; optional in the TypeScript CheckResult type).
    const receipt = signReceipt(
      generateReceipt({
        correlation_id: "cli-strict-schema",
        inputs: { query: "q", context: "c" },
        outputs: { response: "r" },
        checks: [{ check_id: "C1", passed: true, severity: "info", evidence: null }],
        agent_identity: { agent_session_id: "sess-strict-schema" },
      }) as unknown as R,
      kp.privateKey,
      "cli-strict-schema",
    );
    const receiptPath = join(dir, "r.json");
    writeFileSync(receiptPath, JSON.stringify(receipt, null, 2));

    const normal = await run(receiptPath, pubPath, false);
    expect(normal.parsed.errors).toEqual([]);
    expect(normal.exitCode).toBe(0);

    const strict = await run(receiptPath, pubPath, true);
    expect(strict.exitCode).toBe(1);
    expect(strict.parsed.valid).toBe(false);
    expect(strict.parsed.receipt_valid).toBe(false);
    expect(strict.parsed.errors.some((e) => e.startsWith("Schema validation failed") && e.includes("/checks/0"))).toBe(
      true,
    );
  });
});
