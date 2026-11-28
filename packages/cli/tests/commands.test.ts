import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, rmSync, readFileSync, existsSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import yaml from "js-yaml";
import AdmZip from "adm-zip";
import {
  generateKeypair,
  exportPrivateKeyPem,
  exportPublicKeyPem,
  signConstitution,
  saveConstitution,
  loadConstitution,
  verifyConstitutionSignature,
  generateReceipt,
  signReceipt,
  verifyReceipt,
  createBundle,
} from "@sanna-ai/core";
import type { Constitution, CheckResult } from "@sanna-ai/core";
import { POLICY_PRESERVATION_YAML, policySemantics } from "../../core/tests/fixtures/policy-semantics.js";

function makeConstitution(): Constitution {
  return {
    schema_version: "1.0.0",
    identity: {
      agent_name: "cli-test-agent",
      domain: "testing",
      description: "CLI test agent",
      extensions: {},
    },
    provenance: {
      authored_by: "test@sanna.dev",
      approved_by: ["test@sanna.dev"],
      approval_date: "2026-02-22",
      approval_method: "test",
      change_history: [],
      signature: null,
    },
    boundaries: [
      { id: "B001", description: "Test", category: "scope", severity: "medium" },
    ],
    trust_tiers: { autonomous: [], requires_approval: [], prohibited: [] },
    halt_conditions: [],
    invariants: [
      { id: "INV_NO_FABRICATION", rule: "No fabrication", enforcement: "halt", check: null },
    ],
    policy_hash: null,
    authority_boundaries: null,
    trusted_sources: null,
  };
}

describe("CLI Commands (unit tests via imports)", () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "sanna-cli-test-"));
  });

  afterEach(() => {
    try { rmSync(tmpDir, { recursive: true, force: true }); } catch { /* */ }
  });

  describe("init", () => {
    it("should create a constitution file from a template", async () => {
      const { runInit } = await import("../src/commands/init.js");
      const output = join(tmpDir, "constitution.yaml");
      await runInit({
        output,
        template: "developer",
        agentName: "my-agent",
        domain: "test",
        description: "Test agent",
        nonInteractive: true,
      });

      expect(existsSync(output)).toBe(true);
      const content = readFileSync(output, "utf-8");
      expect(content).toContain("my-agent");
      expect(content).toContain("test");
      expect(content).toContain("sanna_constitution");
    });

    it("should use different templates", async () => {
      const { runInit } = await import("../src/commands/init.js");
      for (const template of ["developer", "privacy-focused", "locked-down", "minimal"]) {
        const output = join(tmpDir, `${template}.yaml`);
        await runInit({ output, template, nonInteractive: true });
        expect(existsSync(output)).toBe(true);
      }
    });

    it("should refuse to overwrite existing file", async () => {
      const { runInit } = await import("../src/commands/init.js");
      const output = join(tmpDir, "existing.yaml");
      writeFileSync(output, "existing content");
      process.exitCode = 0;
      await runInit({ output, template: "minimal", nonInteractive: true });
      expect(process.exitCode).toBe(1);
      process.exitCode = 0;
    });
  });

  describe("keygen", () => {
    it("should generate key files in the specified directory", async () => {
      const { runKeygen } = await import("../src/commands/keygen.js");
      const keyDir = join(tmpDir, "keys");
      await runKeygen({ outputDir: keyDir, label: "test" });

      // Should have created .key, .pub, .meta.json files
      const files = require("node:fs").readdirSync(keyDir) as string[];
      const keyFile = files.find((f: string) => f.endsWith(".key"));
      const pubFile = files.find((f: string) => f.endsWith(".pub"));
      const metaFile = files.find((f: string) => f.endsWith(".meta.json"));

      expect(keyFile).toBeDefined();
      expect(pubFile).toBeDefined();
      expect(metaFile).toBeDefined();

      // Meta should contain key_id and label
      const meta = JSON.parse(readFileSync(join(keyDir, metaFile!), "utf-8"));
      expect(meta.key_id).toBeTruthy();
      expect(meta.label).toBe("test");
      expect(meta.scheme).toBe("ed25519");
    });
  });

  describe("sign + verify-constitution round-trip", () => {
    it("should sign a constitution and verify it", () => {
      const keypair = generateKeypair("test");
      const constitution = makeConstitution();

      // Save unsigned constitution
      const constPath = join(tmpDir, "constitution.yaml");
      saveConstitution(constitution, constPath);

      // Sign it
      const loaded = loadConstitution(constPath);
      const signed = signConstitution(loaded, keypair.privateKey, "test@sanna.dev");
      saveConstitution(signed, constPath);

      // Verify
      const reloaded = loadConstitution(constPath);
      expect(reloaded.policy_hash).toBeTruthy();
      expect(reloaded.provenance.signature).toBeTruthy();
      expect(reloaded.provenance.signature!.value).toBeTruthy();
      expect(verifyConstitutionSignature(reloaded, keypair.publicKey)).toBe(true);
    });

    it("sanna sign preserves authored policy and the output passes verify-constitution", async () => {
      const { runSign } = await import("../src/commands/sign.js");
      const { runVerifyConstitution } = await import("../src/commands/verify-constitution.js");
      const keypair = generateKeypair("cli-policy");
      const keyPath = join(tmpDir, "signer.key");
      const pubPath = join(tmpDir, "signer.pub");
      writeFileSync(keyPath, exportPrivateKeyPem(keypair.privateKey));
      writeFileSync(pubPath, exportPublicKeyPem(keypair.publicKey));
      const outputPath = join(tmpDir, "signed.yaml");

      const logs: string[] = [];
      const errs: string[] = [];
      const origLog = console.log;
      const origErr = console.error;
      console.log = (...args: unknown[]) => logs.push(args.join(" "));
      console.error = (...args: unknown[]) => errs.push(args.join(" "));
      try {
        process.exitCode = 0;
        await runSign(POLICY_PRESERVATION_YAML, { privateKey: keyPath, signedBy: "signer@sanna.dev", output: outputPath });
        await runVerifyConstitution(outputPath, { publicKey: pubPath });
      } finally {
        console.log = origLog;
        console.error = origErr;
      }
      expect(errs).toEqual([]);
      expect(process.exitCode).toBe(0);
      expect(logs.join("\n")).toContain("Status:    VERIFIED");
      expect(logs.join("\n")).toContain("scheme=constitution_sig_v2");

      // Persisted semantics match the authored rules (signature/policy_hash aside).
      expect(policySemantics(loadConstitution(outputPath))).toEqual(
        policySemantics(loadConstitution(POLICY_PRESERVATION_YAML)),
      );
    });

    it("verify-constitution rejects a v1 signature alongside unsigned extended rules", async () => {
      const { runVerifyConstitution } = await import("../src/commands/verify-constitution.js");
      const keypair = generateKeypair("cli-v1-guard");
      const pubPath = join(tmpDir, "v1.pub");
      writeFileSync(pubPath, exportPublicKeyPem(keypair.publicKey));

      // Legacy v1 signature over v1-only policy (inspect_scripts at its default).
      const base: Constitution = {
        ...makeConstitution(),
        cli_permissions: { mode: "strict", justification_required: true, inspect_scripts: false, commands: [], invariants: [] },
      };
      const signed = signConstitution(base, keypair.privateKey, "test@sanna.dev", 1);
      const v1Path = join(tmpDir, "v1.yaml");
      saveConstitution(signed, v1Path);

      // Same file with inspect_scripts enabled and reasoning appended after signing;
      // neither changes the frozen v1 bytes, so only the guard can catch it.
      const extended = yaml.load(readFileSync(v1Path, "utf-8")) as Record<string, any>;
      extended.cli_permissions.inspect_scripts = true;
      extended.reasoning = { require_justification_for: ["must_escalate"], checks: {} };
      const extPath = join(tmpDir, "v1-extended.yaml");
      writeFileSync(extPath, yaml.dump(extended));

      const run = async (path: string) => {
        const logs: string[] = [];
        const errs: string[] = [];
        const origLog = console.log;
        const origErr = console.error;
        console.log = (...args: unknown[]) => logs.push(args.join(" "));
        console.error = (...args: unknown[]) => errs.push(args.join(" "));
        try {
          process.exitCode = 0;
          await runVerifyConstitution(path, { publicKey: pubPath });
          return { logs: logs.join("\n"), errs: errs.join("\n"), code: process.exitCode };
        } finally {
          console.log = origLog;
          console.error = origErr;
          process.exitCode = 0;
        }
      };

      const ok = await run(v1Path);
      expect(ok.code).toBe(0);
      expect(ok.logs).toContain("scheme=constitution_sig_v1");
      expect(ok.logs).toContain("Status:    VERIFIED");

      const bad = await run(extPath);
      expect(bad.code).toBe(1);
      expect(bad.logs).not.toContain("VERIFIED");
      expect(bad.errs).toContain("constitution_sig_v1 does not cover");
      expect(bad.errs).toContain("reasoning");
      expect(bad.errs).toContain("cli_permissions.inspect_scripts");
    });

    it("explicit v1 signing of extended policy throws; default signing stays v2", () => {
      const keypair = generateKeypair("cli-v1-sign");
      const authored = loadConstitution(POLICY_PRESERVATION_YAML);
      expect(() => signConstitution(authored, keypair.privateKey, "test@sanna.dev", 1)).toThrow(
        /constitution_sig_v1 cannot bind/,
      );
      const signed = signConstitution(authored, keypair.privateKey, "test@sanna.dev");
      expect(signed.provenance.signature!.scheme).toBe("constitution_sig_v2");
    });
  });

  describe("verify", () => {
    it("should verify a valid receipt", () => {
      const keypair = generateKeypair();
      const checks: CheckResult[] = [
        { check_id: "C1", passed: true, severity: "info", evidence: null },
      ];
      const receipt = generateReceipt({
        correlation_id: "test-001",
        inputs: { q: "test" },
        outputs: { r: "result" },
        checks,
      });
      signReceipt(receipt as unknown as Record<string, unknown>, keypair.privateKey, "test");
      const result = verifyReceipt(receipt as unknown as Record<string, unknown>, keypair.publicKey);
      expect(result.valid).toBe(true);
    });

    it("should detect tampered receipt", () => {
      const keypair = generateKeypair();
      const checks: CheckResult[] = [
        { check_id: "C1", passed: true, severity: "info", evidence: null },
      ];
      const receipt = generateReceipt({
        correlation_id: "test-001",
        inputs: { q: "test" },
        outputs: { r: "result" },
        checks,
      }) as unknown as Record<string, unknown>;
      signReceipt(receipt, keypair.privateKey, "test");

      // Tamper
      (receipt as any).status = "FAIL";
      const result = verifyReceipt(receipt, keypair.publicKey);
      expect(result.valid).toBe(false);
    });
  });

  describe("verify (extended)", () => {
    it("should verify receipt with constitution chain", async () => {
      const { runVerify } = await import("../src/commands/verify.js");
      const keypair = generateKeypair();

      // Create and sign constitution
      const constitution = signConstitution(makeConstitution(), keypair.privateKey, "test@sanna.dev");
      const constPath = join(tmpDir, "verify-const.yaml");
      saveConstitution(constitution, constPath);
      const signedConst = loadConstitution(constPath);

      // Create receipt with matching policy_hash
      const receipt = generateReceipt({
        correlation_id: "verify-chain-test",
        inputs: { q: "test" },
        outputs: { r: "result" },
        checks: [{ check_id: "C1", passed: true, severity: "info", evidence: null }],
        constitution_ref: {
          document_id: "cli-test-agent/1.0",
          policy_hash: signedConst.policy_hash,
          version: "1.0",
        },
      });
      signReceipt(receipt as unknown as Record<string, unknown>, keypair.privateKey, "test");
      const receiptPath = join(tmpDir, "verify-receipt.json");
      writeFileSync(receiptPath, JSON.stringify(receipt, null, 2));

      const pubPath = join(tmpDir, "verify-pub.pub");
      writeFileSync(pubPath, exportPublicKeyPem(keypair.publicKey));

      const logs: string[] = [];
      const origLog = console.log;
      console.log = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        await runVerify(receiptPath, {
          publicKey: pubPath,
          constitution: constPath,
          constitutionPublicKey: pubPath,
        });
      } finally {
        console.log = origLog;
      }

      const output = logs.join("\n");
      expect(output).toContain("VALID");
      expect(output).toContain("constitution_chain");
    });

    it("should detect policy_hash mismatch", async () => {
      const { runVerify } = await import("../src/commands/verify.js");
      const keypair = generateKeypair();

      // Create and sign constitution
      const constitution = signConstitution(makeConstitution(), keypair.privateKey, "test@sanna.dev");
      const constPath = join(tmpDir, "mismatch-const.yaml");
      saveConstitution(constitution, constPath);

      // Create receipt with DIFFERENT policy_hash
      const receipt = generateReceipt({
        correlation_id: "mismatch-test",
        inputs: { q: "test" },
        outputs: { r: "result" },
        checks: [{ check_id: "C1", passed: true, severity: "info", evidence: null }],
        constitution_ref: {
          document_id: "cli-test-agent/1.0",
          policy_hash: "0000000000000000000000000000000000000000000000000000000000000000",
          version: "1.0",
        },
      });
      const receiptPath = join(tmpDir, "mismatch-receipt.json");
      writeFileSync(receiptPath, JSON.stringify(receipt, null, 2));

      const logs: string[] = [];
      const origLog = console.log;
      console.log = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        process.exitCode = 0;
        await runVerify(receiptPath, { constitution: constPath });
      } finally {
        console.log = origLog;
      }

      const output = logs.join("\n");
      expect(output).toContain("INVALID");
      expect(output).toContain("mismatch");
      expect(process.exitCode).toBe(1);
      process.exitCode = 0;
    });

    it("should enforce strict mode", async () => {
      const { runVerify } = await import("../src/commands/verify.js");

      // Create unsigned receipt
      const receipt = generateReceipt({
        correlation_id: "strict-test",
        inputs: { q: "test" },
        outputs: { r: "result" },
        checks: [{ check_id: "C1", passed: true, severity: "info", evidence: null }],
      });
      const receiptPath = join(tmpDir, "strict-receipt.json");
      writeFileSync(receiptPath, JSON.stringify(receipt, null, 2));

      const logs: string[] = [];
      const origLog = console.log;
      console.log = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        process.exitCode = 0;
        await runVerify(receiptPath, { strict: true });
      } finally {
        console.log = origLog;
      }

      expect(process.exitCode).toBe(1);
      const output = logs.join("\n");
      expect(output).toContain("Strict mode");
      process.exitCode = 0;
    });

    it("should output JSON format", async () => {
      const { runVerify } = await import("../src/commands/verify.js");
      const keypair = generateKeypair();

      const receipt = generateReceipt({
        correlation_id: "json-test",
        inputs: { q: "test" },
        outputs: { r: "result" },
        checks: [{ check_id: "C1", passed: true, severity: "info", evidence: null }],
      });
      signReceipt(receipt as unknown as Record<string, unknown>, keypair.privateKey, "test");
      const receiptPath = join(tmpDir, "json-receipt.json");
      writeFileSync(receiptPath, JSON.stringify(receipt, null, 2));

      const pubPath = join(tmpDir, "json-pub.pub");
      writeFileSync(pubPath, exportPublicKeyPem(keypair.publicKey));

      const logs: string[] = [];
      const origLog = console.log;
      console.log = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        await runVerify(receiptPath, { publicKey: pubPath, format: "json" });
      } finally {
        console.log = origLog;
      }

      const parsed = JSON.parse(logs.join("\n"));
      expect(parsed.valid).toBe(true);
      expect(parsed.errors).toBeDefined();
      expect(parsed.checks_performed).toBeDefined();
    });

    it("should warn when constitution is signed but no verification key", async () => {
      const { runVerify } = await import("../src/commands/verify.js");
      const keypair = generateKeypair();

      // Create and sign constitution
      const constitution = signConstitution(makeConstitution(), keypair.privateKey, "test@sanna.dev");
      const constPath = join(tmpDir, "warn-const.yaml");
      saveConstitution(constitution, constPath);
      const signedConst = loadConstitution(constPath);

      // Create receipt with matching policy_hash
      const receipt = generateReceipt({
        correlation_id: "warn-test",
        inputs: { q: "test" },
        outputs: { r: "result" },
        checks: [{ check_id: "C1", passed: true, severity: "info", evidence: null }],
        constitution_ref: {
          document_id: "cli-test-agent/1.0",
          policy_hash: signedConst.policy_hash,
          version: "1.0",
        },
      });
      const receiptPath = join(tmpDir, "warn-receipt.json");
      writeFileSync(receiptPath, JSON.stringify(receipt, null, 2));

      const logs: string[] = [];
      const origLog = console.log;
      console.log = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        await runVerify(receiptPath, { constitution: constPath });
      } finally {
        console.log = origLog;
      }

      const output = logs.join("\n");
      expect(output).toContain("no --constitution-public-key provided");
    });
  });

  describe("inspect", () => {
    it("should pretty-print a receipt without errors", async () => {
      const { runInspect } = await import("../src/commands/inspect.js");
      const receipt = generateReceipt({
        correlation_id: "test-001",
        inputs: { q: "test" },
        outputs: { r: "result" },
        checks: [{ check_id: "C1", passed: true, severity: "info", evidence: null }],
      });
      const receiptPath = join(tmpDir, "receipt.json");
      writeFileSync(receiptPath, JSON.stringify(receipt, null, 2));

      // Capture console output
      const logs: string[] = [];
      const origLog = console.log;
      console.log = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        await runInspect(receiptPath, {});
      } finally {
        console.log = origLog;
      }

      const output = logs.join("\n");
      expect(output).toContain("SANNA RECEIPT");
      expect(output).toContain("PASS");
      expect(output).toContain("C1");
    });

    it("should output JSON when --json flag is set", async () => {
      const { runInspect } = await import("../src/commands/inspect.js");
      const receipt = generateReceipt({
        correlation_id: "test-001",
        inputs: { q: "test" },
        outputs: { r: "result" },
        checks: [{ check_id: "C1", passed: true, severity: "info", evidence: null }],
      });
      const receiptPath = join(tmpDir, "receipt.json");
      writeFileSync(receiptPath, JSON.stringify(receipt, null, 2));

      const logs: string[] = [];
      const origLog = console.log;
      console.log = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        await runInspect(receiptPath, { json: true });
      } finally {
        console.log = origLog;
      }

      const output = logs.join("\n");
      const parsed = JSON.parse(output);
      expect(parsed.receipt_id).toBeTruthy();
    });
  });

  describe("diff", () => {
    it("should detect differences between two files", async () => {
      const { runDiff } = await import("../src/commands/diff.js");
      const fileA = join(tmpDir, "a.yaml");
      const fileB = join(tmpDir, "b.yaml");
      writeFileSync(fileA, "line1\nline2\nline3\n");
      writeFileSync(fileB, "line1\nline2-modified\nline3\n");

      const logs: string[] = [];
      const origLog = console.log;
      console.log = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        await runDiff(fileA, fileB);
      } finally {
        console.log = origLog;
      }

      const output = logs.join("\n");
      expect(output).toContain("---");
      expect(output).toContain("+++");
    });

    it("should report identical files", async () => {
      const { runDiff } = await import("../src/commands/diff.js");
      const fileA = join(tmpDir, "same.yaml");
      writeFileSync(fileA, "same content\n");

      const logs: string[] = [];
      const origLog = console.log;
      console.log = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        await runDiff(fileA, fileA);
      } finally {
        console.log = origLog;
      }

      expect(logs.join("\n")).toContain("identical");
    });
  });

  describe("demo", () => {
    it("should run the full demo without errors", async () => {
      const { runDemo } = await import("../src/commands/demo.js");
      const logs: string[] = [];
      const origLog = console.log;
      console.log = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        await runDemo();
      } finally {
        console.log = origLog;
      }

      const output = logs.join("\n");
      expect(output).toContain("Sanna Demo");
      expect(output).toContain("Generated Ed25519 keypair");
      expect(output).toContain("Signed constitution");
      expect(output).toContain("Generated receipt");
      expect(output).toContain("Signed receipt");
      expect(output).toContain("Verified receipt");
      expect(output).toContain("VALID");
    });
  });

  describe("check-config", () => {
    it("should validate a correct gateway config", async () => {
      const { runCheckConfig } = await import("../src/commands/check-config.js");

      // Create a constitution and config that references it
      const keypair = generateKeypair();
      const constitution = signConstitution(makeConstitution(), keypair.privateKey, "test");
      const constPath = join(tmpDir, "constitution.yaml");
      saveConstitution(constitution, constPath);

      const keyPath = join(tmpDir, "signing.key");
      writeFileSync(keyPath, exportPrivateKeyPem(keypair.privateKey));
      try { require("node:fs").chmodSync(keyPath, 0o600); } catch { /* Windows */ }

      const config = {
        gateway: {
          constitution: constPath,
          signing_key: keyPath,
        },
        downstream: [
          { name: "test-server", command: "node server.js" },
        ],
      };
      const configPath = join(tmpDir, "gateway.yaml");
      writeFileSync(configPath, yaml.dump(config));

      const logs: string[] = [];
      const origLog = console.log;
      console.log = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        process.exitCode = 0;
        await runCheckConfig(configPath);
      } finally {
        console.log = origLog;
      }

      const output = logs.join("\n");
      expect(output).toContain("YAML syntax valid");
      expect(output).toContain("Result: VALID");
    });

    it("should detect missing config file", async () => {
      const { runCheckConfig } = await import("../src/commands/check-config.js");
      const logs: string[] = [];
      const origErr = console.error;
      console.error = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        process.exitCode = 0;
        await runCheckConfig(join(tmpDir, "nonexistent.yaml"));
      } finally {
        console.error = origErr;
      }
      expect(process.exitCode).toBe(1);
      process.exitCode = 0;
    });
  });

  describe("drift-report", () => {
    it("should report error for missing DB", async () => {
      const { runDriftReport } = await import("../src/commands/drift-report.js");
      const logs: string[] = [];
      const origErr = console.error;
      console.error = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        process.exitCode = 0;
        await runDriftReport({ db: join(tmpDir, "nonexistent.db"), window: 30 });
      } finally {
        console.error = origErr;
      }
      expect(process.exitCode).toBe(1);
      expect(logs.join("\n")).toContain("not found");
      process.exitCode = 0;
    });

    it("should generate a drift report from a populated store", async () => {
      const { runDriftReport } = await import("../src/commands/drift-report.js");
      const { ReceiptStore } = await import("@sanna-ai/core");

      process.env.SANNA_ALLOW_TEMP_DB = "1";
      const dbPath = join(tmpDir, "drift.db");
      const store = new ReceiptStore(dbPath);

      // Populate with some receipts
      for (let i = 0; i < 10; i++) {
        store.save({
          receipt_id: `r-${i}`,
          correlation_id: "test",
          timestamp: new Date(Date.now() - i * 86400000).toISOString(),
          status: "PASS",
          checks: [{ check_id: "C1", passed: true, severity: "info", evidence: null }],
          checks_passed: 1,
          checks_failed: 0,
          inputs: { q: "test" },
          outputs: { r: "test" },
          context_hash: "a".repeat(64),
          output_hash: "b".repeat(64),
          constitution_ref: { document_id: "agent-a/1.0", policy_hash: "c".repeat(64) },
        });
      }
      store.close();

      const logs: string[] = [];
      const origLog = console.log;
      console.log = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        process.exitCode = 0;
        await runDriftReport({ db: dbPath, window: 30 });
      } finally {
        console.log = origLog;
        delete process.env.SANNA_ALLOW_TEMP_DB;
      }

      const output = logs.join("\n");
      expect(output).toContain("Fleet Governance Report");
      expect(output).toContain("agent-a");
    });
  });

  describe("approve", () => {
    it("should approve a signed constitution", async () => {
      const { runApprove } = await import("../src/commands/approve.js");
      const keypair = generateKeypair();
      const constitution = signConstitution(makeConstitution(), keypair.privateKey, "test@sanna.dev");
      const constPath = join(tmpDir, "constitution.yaml");
      saveConstitution(constitution, constPath);

      const keyPath = join(tmpDir, "approver.key");
      writeFileSync(keyPath, exportPrivateKeyPem(keypair.privateKey));

      const approvalFile = join(tmpDir, "constitution.approval.json");

      const logs: string[] = [];
      const origLog = console.log;
      console.log = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        await runApprove(constPath, { privateKey: keyPath, approvalFile });
      } finally {
        console.log = origLog;
      }

      expect(existsSync(approvalFile)).toBe(true);
      const request = JSON.parse(readFileSync(approvalFile, "utf-8"));
      expect(request.status).toBe("approved");
      expect(request.approvals.length).toBe(1);
    });

    it("should reject unsigned constitution", async () => {
      const { runApprove } = await import("../src/commands/approve.js");
      const keypair = generateKeypair();
      const constitution = makeConstitution();
      const constPath = join(tmpDir, "unsigned.yaml");
      saveConstitution(constitution, constPath);

      const keyPath = join(tmpDir, "approver.key");
      writeFileSync(keyPath, exportPrivateKeyPem(keypair.privateKey));

      const logs: string[] = [];
      const origErr = console.error;
      console.error = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        process.exitCode = 0;
        await runApprove(constPath, { privateKey: keyPath });
      } finally {
        console.error = origErr;
      }
      expect(process.exitCode).toBe(1);
      process.exitCode = 0;
    });

    it("should add to existing approval requiring multiple approvers", async () => {
      const { runApprove } = await import("../src/commands/approve.js");
      const keypair1 = generateKeypair();
      const keypair2 = generateKeypair();
      const constitution = signConstitution(makeConstitution(), keypair1.privateKey, "test@sanna.dev");
      const constPath = join(tmpDir, "multi.yaml");
      saveConstitution(constitution, constPath);

      const keyPath1 = join(tmpDir, "approver1.key");
      const keyPath2 = join(tmpDir, "approver2.key");
      writeFileSync(keyPath1, exportPrivateKeyPem(keypair1.privateKey));
      writeFileSync(keyPath2, exportPrivateKeyPem(keypair2.privateKey));

      const approvalFile = join(tmpDir, "multi.approval.json");

      const logs: string[] = [];
      const origLog = console.log;
      console.log = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        // First approval — creates request requiring 2
        await runApprove(constPath, {
          privateKey: keyPath1,
          approvalFile,
          requiredApprovals: "2",
        });

        // After first approval, status should still be pending
        let request = JSON.parse(readFileSync(approvalFile, "utf-8"));
        expect(request.status).toBe("pending");
        expect(request.approvals.length).toBe(1);

        // Second approval
        await runApprove(constPath, {
          privateKey: keyPath2,
          approvalFile,
        });

        request = JSON.parse(readFileSync(approvalFile, "utf-8"));
        expect(request.status).toBe("approved");
        expect(request.approvals.length).toBe(2);
      } finally {
        console.log = origLog;
      }
    });
  });

  describe("bundle-create", () => {
    function createTestBundle(dir: string) {
      const keypair = generateKeypair();
      const constitution = signConstitution(makeConstitution(), keypair.privateKey, "test@sanna.dev");
      const constPath = join(dir, "constitution.yaml");
      saveConstitution(constitution, constPath);

      const keyPath = join(dir, "signing.key");
      const pubPath = join(dir, "signing.pub");
      writeFileSync(keyPath, exportPrivateKeyPem(keypair.privateKey));
      writeFileSync(pubPath, exportPublicKeyPem(keypair.publicKey));

      const receipt = generateReceipt({
        correlation_id: "bundle-test",
        inputs: { q: "test" },
        outputs: { r: "result" },
        checks: [{ check_id: "C1", passed: true, severity: "info", evidence: null }],
      });
      signReceipt(receipt as unknown as Record<string, unknown>, keypair.privateKey, "test");
      const receiptPath = join(dir, "receipt.json");
      writeFileSync(receiptPath, JSON.stringify(receipt, null, 2));

      return { constPath, keyPath, pubPath, receiptPath };
    }

    it("should create an evidence bundle", async () => {
      const { runBundleCreate } = await import("../src/commands/bundle-create.js");
      const { constPath, pubPath, receiptPath } = createTestBundle(tmpDir);
      const outputPath = join(tmpDir, "evidence.zip");

      const logs: string[] = [];
      const origLog = console.log;
      console.log = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        await runBundleCreate({
          receipt: receiptPath,
          constitution: constPath,
          publicKey: pubPath,
          output: outputPath,
        });
      } finally {
        console.log = origLog;
      }

      expect(existsSync(outputPath)).toBe(true);
      expect(logs.join("\n")).toContain("Evidence bundle created");
    });

    it("should error on missing receipt", async () => {
      const { runBundleCreate } = await import("../src/commands/bundle-create.js");
      const logs: string[] = [];
      const origErr = console.error;
      console.error = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        process.exitCode = 0;
        await runBundleCreate({
          receipt: join(tmpDir, "nonexistent.json"),
          constitution: join(tmpDir, "nonexistent.yaml"),
          publicKey: join(tmpDir, "nonexistent.pub"),
          output: join(tmpDir, "out.zip"),
        });
      } finally {
        console.error = origErr;
      }
      expect(process.exitCode).toBe(1);
      process.exitCode = 0;
    });
  });

  describe("bundle-verify", () => {
    function createTestBundleZip(dir: string): string {
      const keypair = generateKeypair();
      const constitution = signConstitution(makeConstitution(), keypair.privateKey, "test@sanna.dev");
      const constPath = join(dir, "bv-constitution.yaml");
      saveConstitution(constitution, constPath);

      const pubPath = join(dir, "bv-signing.pub");
      writeFileSync(pubPath, exportPublicKeyPem(keypair.publicKey));

      // Load the signed constitution to get its policy_hash for the receipt
      const signedConst = loadConstitution(constPath);

      const receipt = generateReceipt({
        correlation_id: "bundle-verify-test",
        inputs: { q: "test" },
        outputs: { r: "result" },
        checks: [{ check_id: "C1", passed: true, severity: "info", evidence: null }],
        constitution_ref: {
          document_id: "cli-test-agent/1.0",
          policy_hash: signedConst.policy_hash,
          version: "1.0",
        },
      });
      signReceipt(receipt as unknown as Record<string, unknown>, keypair.privateKey, "test");
      const receiptPath = join(dir, "bv-receipt.json");
      writeFileSync(receiptPath, JSON.stringify(receipt, null, 2));

      const bundlePath = join(dir, "test-bundle.zip");
      createBundle({
        receiptPath,
        constitutionPath: constPath,
        publicKeyPath: pubPath,
        outputPath: bundlePath,
      });
      return bundlePath;
    }

    it("should verify a valid bundle", async () => {
      const { runBundleVerify } = await import("../src/commands/bundle-verify.js");
      const bundlePath = createTestBundleZip(tmpDir);

      const logs: string[] = [];
      const origLog = console.log;
      console.log = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        await runBundleVerify(bundlePath, {});
      } finally {
        console.log = origLog;
      }

      const output = logs.join("\n");
      expect(output).toContain("Verdict:  VALID");
    });

    it("should output JSON with --json flag", async () => {
      const { runBundleVerify } = await import("../src/commands/bundle-verify.js");
      const bundlePath = createTestBundleZip(tmpDir);

      const logs: string[] = [];
      const origLog = console.log;
      console.log = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        await runBundleVerify(bundlePath, { json: true });
      } finally {
        console.log = origLog;
      }

      const parsed = JSON.parse(logs.join("\n"));
      expect(parsed.valid).toBe(true);
    });

    it("should reject invalid zip", async () => {
      const { runBundleVerify } = await import("../src/commands/bundle-verify.js");
      const fakePath = join(tmpDir, "fake-bundle.zip");
      writeFileSync(fakePath, Buffer.from("not a zip file"));

      const logs: string[] = [];
      const origLog = console.log;
      console.log = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        process.exitCode = 0;
        await runBundleVerify(fakePath, {});
      } finally {
        console.log = origLog;
      }

      const output = logs.join("\n");
      expect(output).toContain("INVALID");
      expect(process.exitCode).toBe(1);
      process.exitCode = 0;
    });

    it("warning banner when no anchor (stderr, non-JSON)", async () => {
      const { runBundleVerify } = await import("../src/commands/bundle-verify.js");
      const bundlePath = createTestBundleZip(tmpDir);
      const errs: string[] = [];
      const origErr = console.error;
      console.error = (...args: unknown[]) => errs.push(args.join(" "));
      try {
        await runBundleVerify(bundlePath, {});
      } finally {
        console.error = origErr;
      }
      expect(errs.join("\n")).toContain("WARNING: BUNDLE VERIFIED SELF-CONSISTENTLY ONLY");
    });

    it("no warning banner in JSON mode", async () => {
      const { runBundleVerify } = await import("../src/commands/bundle-verify.js");
      const bundlePath = createTestBundleZip(tmpDir);
      const errs: string[] = [];
      const logs: string[] = [];
      const origErr = console.error;
      const origLog = console.log;
      console.error = (...args: unknown[]) => errs.push(args.join(" "));
      console.log = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        await runBundleVerify(bundlePath, { json: true });
      } finally {
        console.error = origErr;
        console.log = origLog;
      }
      expect(errs.join("\n")).not.toContain("WARNING:");
      const parsed = JSON.parse(logs.join("\n"));
      expect(parsed.trust_anchored).toBe(false);
    });

    it("loads trust anchor from --trusted-key-ids file", async () => {
      const { runBundleVerify } = await import("../src/commands/bundle-verify.js");
      const bundlePath = createTestBundleZip(tmpDir);
      const zip = new AdmZip(bundlePath);
      const pubEntry = zip
        .getEntries()
        .find((e) => e.entryName.startsWith("public_keys/") && e.entryName.endsWith(".pub"))!;
      const keyId = pubEntry.entryName.slice("public_keys/".length, -4);
      const anchorFile = join(tmpDir, "anchor.txt");
      writeFileSync(anchorFile, `# trusted operator keys\n${keyId}\n`);

      const errs: string[] = [];
      const logs: string[] = [];
      const origErr = console.error;
      const origLog = console.log;
      console.error = (...args: unknown[]) => errs.push(args.join(" "));
      console.log = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        await runBundleVerify(bundlePath, { json: true, trustedKeyIds: anchorFile });
      } finally {
        console.error = origErr;
        console.log = origLog;
      }
      const parsed = JSON.parse(logs.join("\n"));
      expect(parsed.valid).toBe(true);
      expect(parsed.trust_anchored).toBe(true);
      expect(errs.join("\n")).toContain("Loaded trust anchor: 1 key_id(s)");
      // Path must NOT appear in the log line (CodeQL clear-text-logging hygiene).
      expect(errs.join("\n")).not.toContain(anchorFile);
    });

    it("env var SANNA_TRUSTED_KEY_IDS picked up when flag absent", async () => {
      const { runBundleVerify } = await import("../src/commands/bundle-verify.js");
      const bundlePath = createTestBundleZip(tmpDir);
      const zip = new AdmZip(bundlePath);
      const pubEntry = zip
        .getEntries()
        .find((e) => e.entryName.startsWith("public_keys/") && e.entryName.endsWith(".pub"))!;
      const keyId = pubEntry.entryName.slice("public_keys/".length, -4);
      const anchorFile = join(tmpDir, "env-anchor.txt");
      writeFileSync(anchorFile, `${keyId}\n`);

      const prev = process.env.SANNA_TRUSTED_KEY_IDS;
      process.env.SANNA_TRUSTED_KEY_IDS = anchorFile;
      const logs: string[] = [];
      const origLog = console.log;
      console.log = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        await runBundleVerify(bundlePath, { json: true });
      } finally {
        console.log = origLog;
        if (prev === undefined) delete process.env.SANNA_TRUSTED_KEY_IDS;
        else process.env.SANNA_TRUSTED_KEY_IDS = prev;
      }
      const parsed = JSON.parse(logs.join("\n"));
      expect(parsed.trust_anchored).toBe(true);
    });

    it("malformed anchor file: line-numbered error", async () => {
      const { runBundleVerify } = await import("../src/commands/bundle-verify.js");
      const bundlePath = createTestBundleZip(tmpDir);
      const anchorFile = join(tmpDir, "bad-anchor.txt");
      writeFileSync(anchorFile, "# header\nnotahex\n");
      const errs: string[] = [];
      const origErr = console.error;
      process.exitCode = 0;
      console.error = (...args: unknown[]) => errs.push(args.join(" "));
      try {
        await runBundleVerify(bundlePath, { json: true, trustedKeyIds: anchorFile });
      } finally {
        console.error = origErr;
      }
      expect(errs.join("\n")).toMatch(/:2:.*not a 64-hex key_id/);
      expect(process.exitCode).toBe(1);
      process.exitCode = 0;
    });

    it("empty anchor file: rejects", async () => {
      const { runBundleVerify } = await import("../src/commands/bundle-verify.js");
      const bundlePath = createTestBundleZip(tmpDir);
      const anchorFile = join(tmpDir, "empty-anchor.txt");
      writeFileSync(anchorFile, "# only comments\n\n");
      const errs: string[] = [];
      const origErr = console.error;
      process.exitCode = 0;
      console.error = (...args: unknown[]) => errs.push(args.join(" "));
      try {
        await runBundleVerify(bundlePath, { json: true, trustedKeyIds: anchorFile });
      } finally {
        console.error = origErr;
      }
      expect(errs.join("\n")).toContain("empty after stripping comments");
      expect(process.exitCode).toBe(1);
      process.exitCode = 0;
    });
  });

  describe("generate", () => {
    it("should generate a receipt from trace data", async () => {
      const { runGenerate } = await import("../src/commands/generate.js");
      const traceData = {
        inputs: { query: "test question" },
        outputs: { response: "test answer" },
        checks: [{ check_id: "C1", passed: true, severity: "info", evidence: null }],
      };
      const tracePath = join(tmpDir, "trace.json");
      writeFileSync(tracePath, JSON.stringify(traceData));

      const outputPath = join(tmpDir, "generated-receipt.json");
      const logs: string[] = [];
      const origLog = console.log;
      console.log = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        await runGenerate(tracePath, { output: outputPath });
      } finally {
        console.log = origLog;
      }

      expect(existsSync(outputPath)).toBe(true);
      const receipt = JSON.parse(readFileSync(outputPath, "utf-8"));
      expect(receipt.receipt_id).toBeTruthy();
      expect(receipt.receipt_fingerprint).toBeTruthy();
    });

    it("should sign when --signing-key provided", async () => {
      const { runGenerate } = await import("../src/commands/generate.js");
      const keypair = generateKeypair();
      const keyPath = join(tmpDir, "gen-signing.key");
      writeFileSync(keyPath, exportPrivateKeyPem(keypair.privateKey));

      const traceData = {
        inputs: { query: "test" },
        outputs: { response: "answer" },
        checks: [],
      };
      const tracePath = join(tmpDir, "trace-sign.json");
      writeFileSync(tracePath, JSON.stringify(traceData));

      const outputPath = join(tmpDir, "signed-receipt.json");
      const logs: string[] = [];
      const origLog = console.log;
      console.log = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        await runGenerate(tracePath, { signingKey: keyPath, output: outputPath });
      } finally {
        console.log = origLog;
      }

      const receipt = JSON.parse(readFileSync(outputPath, "utf-8"));
      expect(receipt.receipt_signature).toBeTruthy();
      expect(receipt.receipt_signature.signature).toBeTruthy();
    });

    it("should error on missing inputs", async () => {
      const { runGenerate } = await import("../src/commands/generate.js");
      const traceData = { outputs: { response: "answer" } };
      const tracePath = join(tmpDir, "bad-trace.json");
      writeFileSync(tracePath, JSON.stringify(traceData));

      const logs: string[] = [];
      const origErr = console.error;
      console.error = (...args: unknown[]) => logs.push(args.join(" "));
      try {
        process.exitCode = 0;
        await runGenerate(tracePath, {});
      } finally {
        console.error = origErr;
      }
      expect(process.exitCode).toBe(1);
      process.exitCode = 0;
    });
  });
});

// ── SAN-214: LEGACY RECEIPT NOTE walkthrough CLI tests ───────────────

describe("SAN-214 CLI walkthrough (LEGACY RECEIPT NOTE)", () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "sanna-san214-cli-"));
  });

  afterEach(() => {
    try { rmSync(tmpDir, { recursive: true, force: true }); } catch { /* */ }
  });

  // Helper: write a receipt to a temp file and return its path.
  function writeReceipt(receipt: Record<string, unknown>): string {
    const p = join(tmpDir, `receipt-${Date.now()}.json`);
    writeFileSync(p, JSON.stringify(receipt, null, 2));
    return p;
  }

  // Helper: run runVerify and capture stdout.
  async function captureVerify(receiptPath: string): Promise<string> {
    const { runVerify } = await import("../src/commands/verify.js");
    const logs: string[] = [];
    const origLog = console.log;
    console.log = (...args: unknown[]) => logs.push(args.join(" "));
    try {
      process.exitCode = 0;
      await runVerify(receiptPath, {});
    } finally {
      console.log = origLog;
    }
    process.exitCode = 0;
    return logs.join("\n");
  }

  // san214-cli-1: cv=7 receipt with status=PASS AND enforcement.action=halted.
  // Walkthrough SHOULD appear.

  it("san214-cli-1: cv=7 + action=halted + status=PASS shows LEGACY RECEIPT NOTE", async () => {
    const r = generateReceipt({
      correlation_id: "san214-cli-1",
      inputs: { q: "test" },
      outputs: { a: "ok" },
      checks: [
        { check_id: "C1", passed: true, severity: "info", evidence: null },
      ],
    }) as unknown as Record<string, unknown>;
    r.checks_version = "7";
    r.status = "PASS";
    r.enforcement = { action: "halted" };

    const output = await captureVerify(writeReceipt(r));
    expect(output).toContain("LEGACY RECEIPT NOTE");
    expect(output).toContain("predates the Sprint 15 integrity fix");
    expect(output).toContain("halted");
  });

  // san214-cli-2: cv=8 + action=halted + status=PASS → walkthrough should NOT appear.
  // cv=8 is not < 8, so the walkthrough condition is false.

  it("san214-cli-2: cv=8 + action=halted + status=PASS does NOT show LEGACY RECEIPT NOTE", async () => {
    const r = generateReceipt({
      correlation_id: "san214-cli-2",
      inputs: { q: "test" },
      outputs: { a: "ok" },
      checks: [
        { check_id: "C1", passed: true, severity: "info", evidence: null },
      ],
      enforcementSurface: "middleware",
      invariantsScope: "full",
      enforcement: { action: "halted" },
    }) as unknown as Record<string, unknown>;
    r.status = "PASS";

    const output = await captureVerify(writeReceipt(r));
    expect(output).not.toContain("LEGACY RECEIPT NOTE");
  });

  // san214-cli-3: cv=7 receipt WITHOUT enforcement field → no walkthrough.
  // No enforcement.action → condition false.

  it("san214-cli-3: cv=7 + no enforcement field does NOT show LEGACY RECEIPT NOTE", async () => {
    const r = generateReceipt({
      correlation_id: "san214-cli-3",
      inputs: { q: "test" },
      outputs: { a: "ok" },
      checks: [
        { check_id: "C1", passed: true, severity: "info", evidence: null },
      ],
    }) as unknown as Record<string, unknown>;
    r.checks_version = "7";
    // No enforcement field — status=PASS from checks, no mismatch

    const output = await captureVerify(writeReceipt(r));
    expect(output).not.toContain("LEGACY RECEIPT NOTE");
  });

  // san214-cli-4: cv=7 receipt, enforcement.action=allowed, status=PASS — no mismatch.
  // No status mismatch → no walkthrough.

  it("san214-cli-4: cv=7 + action=allowed + status=PASS (no mismatch) does NOT show LEGACY RECEIPT NOTE", async () => {
    const r = generateReceipt({
      correlation_id: "san214-cli-4",
      inputs: { q: "test" },
      outputs: { a: "ok" },
      checks: [
        { check_id: "C1", passed: true, severity: "info", evidence: null },
      ],
    }) as unknown as Record<string, unknown>;
    r.checks_version = "7";
    r.enforcement = { action: "allowed" };
    // status=PASS matches computed PASS for action=allowed — no mismatch

    const output = await captureVerify(writeReceipt(r));
    expect(output).not.toContain("LEGACY RECEIPT NOTE");
  });
});
