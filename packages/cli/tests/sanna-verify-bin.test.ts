/**
 * Dedicated `sanna-verify` bin contract (verifier-first staging).
 *
 * Drives the BUILT bin (packages/cli/dist/sanna-verify.js) in a child
 * process, like dist-regression.test.ts in core relies on a prior build: CI
 * and the local gate run `npm run build` before `vitest run`. A missing build
 * fails loudly here instead of skipping, because these are boundary
 * assertions:
 *
 *   - the package maps the `sanna-verify` bin to the verify-only entry;
 *   - `--version` reports the installed package version;
 *   - writer subcommand names (generate, keygen, sign, bundle-create,
 *     gateway, ...) do not dispatch. A bare name is read as a receipt path.
 *     None of those names exists as a file in this work directory, so each
 *     attempt below (many with writer-style option tails) exits nonzero and
 *     writes nothing;
 *   - the strict single-receipt template accepts a correctly signed receipt
 *     and fails closed on a wrong key, a tampered receipt and an unsigned
 *     receipt;
 *   - output and exit status are identical to `sanna verify` (no copied
 *     parser, no behavioral drift).
 *
 * Packed-tarball installs and the historical/new signed canaries are run by
 * the release coordinator against packed artifacts; this test only proves
 * the in-repo build.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  generateKeypair,
  exportPublicKeyPem,
  generateReceipt,
  signReceipt,
  TOOL_VERSION,
} from "@sanna-ai/core";

const cliDir = resolve(__dirname, "..");
const binPath = join(cliDir, "dist", "sanna-verify.js");
const generalBinPath = join(cliDir, "dist", "index.js");
const cliPkg = JSON.parse(readFileSync(join(cliDir, "package.json"), "utf-8")) as {
  version: string;
  bin: Record<string, string>;
};

let work: string;
let home: string;

function run(bin: string, args: string[]) {
  return spawnSync(process.execPath, [bin, ...args], {
    cwd: work,
    encoding: "utf-8",
    env: { ...process.env, HOME: home, USERPROFILE: home },
    timeout: 20000,
  });
}

const verify = (args: string[]) => run(binPath, args);

function listTree(dir: string): string[] {
  return (readdirSync(dir, { recursive: true }) as string[]).map(String).sort();
}

describe("sanna-verify bin (verify-only entry)", () => {
  let receiptPath: string;
  let pubPath: string;
  let otherPubPath: string;
  let tamperedPath: string;
  let unsignedPath: string;
  let duplicatePath: string;

  beforeAll(() => {
    if (!existsSync(binPath)) {
      throw new Error(
        `${binPath} is missing. Build first (npm run build). This must fail, never skip: ` +
          "it guards the verifier-only bin boundary.",
      );
    }
    work = mkdtempSync(join(tmpdir(), "sanna-verify-bin-"));
    home = join(work, "home");
    mkdirSync(home);

    const kp = generateKeypair("bin-test");
    const other = generateKeypair("bin-test-other");
    pubPath = join(work, "trusted.pub");
    otherPubPath = join(work, "other.pub");
    writeFileSync(pubPath, exportPublicKeyPem(kp.publicKey));
    writeFileSync(otherPubPath, exportPublicKeyPem(other.publicKey));

    const params = {
      correlation_id: "sanna-verify-bin",
      inputs: { query: "q", context: "c" },
      outputs: { response: "r" },
      // `name` is required by the pinned CheckResult schema (enforced by --strict).
      checks: [{ check_id: "C1", name: "Context Grounding", passed: true, severity: "info", evidence: null }],
      agent_identity: { agent_session_id: "sess-bin" },
    };
    const signed = signReceipt(
      generateReceipt(params) as unknown as Record<string, unknown>,
      kp.privateKey,
      "bin-test",
    );
    receiptPath = join(work, "receipt.json");
    writeFileSync(receiptPath, JSON.stringify(signed, null, 2));

    const tampered = JSON.parse(JSON.stringify(signed)) as Record<string, unknown>;
    tampered.outputs = { response: "tampered" };
    tamperedPath = join(work, "tampered.json");
    writeFileSync(tamperedPath, JSON.stringify(tampered, null, 2));

    unsignedPath = join(work, "unsigned.json");
    const unsignedText = JSON.stringify(generateReceipt(params), null, 2);
    writeFileSync(unsignedPath, unsignedText);

    // Neutral unsigned receipt repeating nested members with identical values.
    const dup = unsignedText.replace('"query": "q",', '"query": "q",\n    "query": "q",');
    if (dup === unsignedText) throw new Error("duplicate-member fixture was not constructed");
    duplicatePath = join(work, "duplicate-member.json");
    writeFileSync(duplicatePath, dup);

    writeFileSync(join(work, "trace.json"), JSON.stringify({ correlation_id: "t", inputs: {}, outputs: {} }));
  }, 30000);

  afterAll(() => {
    if (work) rmSync(work, { recursive: true, force: true });
  });

  it("package maps the sanna-verify bin to the verify-only entry", () => {
    expect(cliPkg.bin["sanna-verify"]).toBe("./dist/sanna-verify.js");
    expect(cliPkg.bin.sanna).toBe("./dist/index.js");
    expect(readFileSync(binPath, "utf-8").startsWith("#!/usr/bin/env node")).toBe(true);
  });

  it("--version reports the installed package version (lockstepped with core TOOL_VERSION)", () => {
    const r = verify(["--version"]);
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout.trim()).toBe(cliPkg.version);
    expect(r.stdout.trim()).toBe(TOOL_VERSION);
  });

  it("--help describes only single-receipt verification", () => {
    const r = verify(["--help"]);
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toContain("Usage: sanna-verify");
    // No subcommand table at all; verify's own option text legitimately
    // mentions "approver"/"approved", so only unambiguous writer names are listed.
    expect(r.stdout).not.toContain("Commands:");
    for (const writer of ["keygen", "generate", "bundle-create", "gateway", "migrate", "demo"]) {
      expect(r.stdout).not.toContain(writer);
    }
  });

  it("writer and other subcommands are not dispatchable: nonzero exit, nothing written", () => {
    const before = listTree(work);
    const attempts: string[][] = [
      ["generate", "trace.json"],
      ["generate", "trace.json", "--output", "out.json"],
      ["keygen"],
      ["keygen", "-o", "keys"],
      ["keygen", "--output-dir", "keys", "--label", "x"],
      ["sign", "c.yaml", "--private-key", "k.key"],
      ["bundle-create", "--receipt", "receipt.json", "--output", "b.zip"],
      ["gateway", "--config", "gw.yaml"],
      ["init"],
      ["approve", "c.yaml"],
      ["demo"],
      ["migrate", "x"],
      ["verify", "receipt.json"],
      ["receipt.json", "extra.json"],
      [],
    ];
    for (const args of attempts) {
      const r = verify(args);
      expect(r.status, `sanna-verify ${args.join(" ")} must fail`).not.toBe(0);
      expect(r.status, `sanna-verify ${args.join(" ")} must exit, not be killed`).not.toBeNull();
    }
    expect(listTree(work)).toEqual(before);
    expect(existsSync(join(home, ".sanna"))).toBe(false);
  }, 60000);

  it("strict template accepts a correctly signed receipt", () => {
    const r = verify([receiptPath, "--strict", "--public-key", pubPath, "--format", "json"]);
    expect(r.status, r.stdout + r.stderr).toBe(0);
    const out = JSON.parse(r.stdout) as { valid: boolean; receipt_valid: boolean; errors: string[] };
    expect(out.valid).toBe(true);
    expect(out.receipt_valid).toBe(true);
    expect(out.errors).toEqual([]);
  });

  it("strict template fails closed on wrong key, tampered input, unsigned receipt and missing key", () => {
    const cases: Array<[string, string[]]> = [
      ["wrong key", [receiptPath, "--strict", "--public-key", otherPubPath, "--format", "json"]],
      ["tampered", [tamperedPath, "--strict", "--public-key", pubPath, "--format", "json"]],
      ["unsigned", [unsignedPath, "--strict", "--public-key", pubPath, "--format", "json"]],
      ["no key", [receiptPath, "--strict", "--format", "json"]],
    ];
    for (const [name, args] of cases) {
      const r = verify(args);
      expect(r.status, `${name}: ${r.stdout}${r.stderr}`).toBe(1);
      const out = JSON.parse(r.stdout) as { valid: boolean; errors: string[] };
      expect(out.valid, name).toBe(false);
      expect(out.errors.length, name).toBeGreaterThan(0);
    }
    const missing = verify([join(work, "absent.json"), "--strict", "--public-key", pubPath, "--format", "json"]);
    expect(missing.status).not.toBe(0);
  }, 30000);

  it("rejects a duplicate JSON object member name before verification, like `sanna verify`", () => {
    for (const args of [
      [duplicatePath, "--format", "json"],
      [duplicatePath],
      [duplicatePath, "--strict", "--public-key", pubPath, "--format", "json"],
    ]) {
      const dedicated = verify(args);
      expect(dedicated.status, dedicated.stdout + dedicated.stderr).toBe(1);
      expect(dedicated.stdout).toBe("");
      expect(dedicated.stderr).toContain("Error: Invalid JSON in receipt:");
      expect(dedicated.stderr).toContain("Duplicate object member name");
      const general = run(generalBinPath, ["verify", ...args]);
      expect(general.status).toBe(dedicated.status);
      expect(general.stdout).toBe(dedicated.stdout);
      expect(general.stderr).toContain("Duplicate object member name");
    }
  }, 30000);

  it("matches `sanna verify` output and exit status exactly", () => {
    for (const args of [
      [receiptPath, "--strict", "--public-key", pubPath, "--format", "json"],
      [tamperedPath, "--strict", "--public-key", pubPath, "--format", "json"],
      [receiptPath, "--strict", "--public-key", otherPubPath],
    ]) {
      const dedicated = verify(args);
      const general = run(generalBinPath, ["verify", ...args]);
      expect(dedicated.status).toBe(general.status);
      expect(dedicated.stdout).toBe(general.stdout);
    }
  }, 30000);
});
