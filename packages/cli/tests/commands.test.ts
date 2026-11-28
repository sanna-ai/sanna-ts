import { describe, it, expect, beforeEach, afterEach } from "vitest";
import {
  mkdtempSync,
  rmSync,
  readFileSync,
  existsSync,
  writeFileSync,
  symlinkSync,
  linkSync,
  unlinkSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { spawn } from "node:child_process";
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
  createApprovalRequest,
  signApproval,
  createConstitutionApproval,
  addConstitutionApproval,
  verifyConstitutionApproval,
  buildReceiptConstitutionRef,
  getKeyId,
  APPROVAL_ENVELOPE_FORMAT,
} from "@sanna-ai/core";
import type { KeyObject } from "node:crypto";
import type { Constitution, CheckResult } from "@sanna-ai/core";
import { POLICY_PRESERVATION_YAML, policySemantics } from "../../core/tests/fixtures/policy-semantics.js";
import { PYTHON_APPROVED_YAML } from "../../core/tests/fixtures/identity-approval.js";
import { constitutionToSignableDict, computeCanonicalSignableJson } from "../../core/src/constitution.js";
import { getKeyId, sign } from "../../core/src/crypto.js";
import { hashObj } from "../../core/src/hashing.js";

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

    it("sanna sign refuses (writing nothing) to invalidate a genuine Python approval; claims kept once approval is removed", async () => {
      const { runSign } = await import("../src/commands/sign.js");
      const { runVerifyConstitution } = await import("../src/commands/verify-constitution.js");
      const keypair = generateKeypair("cli-claims");
      const keyPath = join(tmpDir, "claims.key");
      const pubPath = join(tmpDir, "claims.pub");
      writeFileSync(keyPath, exportPrivateKeyPem(keypair.privateKey));
      writeFileSync(pubPath, exportPublicKeyPem(keypair.publicKey));

      // Exact-revision approval (content_hash ≠ policy_hash): in-place and
      // --output signing both refuse before any write.
      const approvedPath = join(tmpDir, "approved.yaml");
      const refusedOut = join(tmpDir, "refused-out.yaml");
      writeFileSync(approvedPath, PYTHON_APPROVED_YAML, "utf-8");
      await expect(runSign(approvedPath, { privateKey: keyPath })).rejects.toThrow(/Refusing to re-sign/);
      await expect(runSign(approvedPath, { privateKey: keyPath, output: refusedOut })).rejects.toThrow(
        /Refusing to re-sign/,
      );
      expect(readFileSync(approvedPath, "utf-8")).toBe(PYTHON_APPROVED_YAML);
      expect(existsSync(refusedOut)).toBe(false);

      // Approval explicitly removed: signing proceeds and carries the claims unchanged.
      const source = yaml.load(PYTHON_APPROVED_YAML) as Record<string, any>;
      delete source.approval;
      const unapprovedPath = join(tmpDir, "unapproved.yaml");
      writeFileSync(unapprovedPath, yaml.dump(source, { lineWidth: -1 }), "utf-8");
      const outPath = join(tmpDir, "unapproved-signed.yaml");

      const logs: string[] = [];
      const errs: string[] = [];
      const origLog = console.log;
      const origErr = console.error;
      console.log = (...args: unknown[]) => logs.push(args.join(" "));
      console.error = (...args: unknown[]) => errs.push(args.join(" "));
      try {
        process.exitCode = 0;
        await runSign(unapprovedPath, { privateKey: keyPath, signedBy: "signer@sanna.dev", output: outPath });
        await runVerifyConstitution(outPath, { publicKey: pubPath });
      } finally {
        console.log = origLog;
        console.error = origErr;
      }
      expect(errs).toEqual([]);
      expect(process.exitCode).toBe(0);
      expect(logs.join("\n")).toContain("Status:    VERIFIED");

      const saved = yaml.load(readFileSync(outPath, "utf-8")) as Record<string, any>;
      expect(saved.identity.identity_claims).toEqual(source.identity.identity_claims);
      expect("approval" in saved).toBe(false);
    });

    it("verify-constitution reports policy_hash scope: core, legacy TS, and content mismatch", async () => {
      const { runVerifyConstitution } = await import("../src/commands/verify-constitution.js");
      const keypair = generateKeypair("cli-policy-hash");
      const pubPath = join(tmpDir, "ph.pub");
      writeFileSync(pubPath, exportPublicKeyPem(keypair.publicKey));

      // Correctly signed with a caller-chosen stored policy_hash (v2 bytes).
      const signWithHash = (c: Constitution, policyHash: string | null, signedAt: string): Constitution => {
        const s = structuredClone(c);
        s.provenance = {
          ...s.provenance,
          signature: {
            value: "", key_id: getKeyId(keypair.privateKey), signed_by: "test@sanna.dev",
            signed_at: signedAt, scheme: "constitution_sig_v2",
          },
        };
        // null: replay the pre-fix SDK (hash of the signable dict as it stands).
        s.policy_hash = policyHash ?? hashObj(constitutionToSignableDict(s, 2));
        s.provenance.signature!.value = sign(
          Buffer.from(computeCanonicalSignableJson(s, 2), "utf-8"),
          keypair.privateKey,
        );
        return s;
      };

      const run = async (c: Constitution, name: string) => {
        const path = join(tmpDir, name);
        saveConstitution(c, path);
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

      const current = await run(signConstitution(makeConstitution(), keypair.privateKey, "test@sanna.dev"), "core.yaml");
      expect(current.code).toBe(0);
      expect(current.logs).toContain("Hash:      VALID");
      expect(current.logs).toContain("Status:    VERIFIED");

      const legacy = await run(signWithHash(makeConstitution(), null, "2026-02-01T00:00:00.000Z"), "legacy.yaml");
      expect(legacy.code).toBe(0);
      expect(legacy.logs).toContain("Hash:      LEGACY");
      expect(legacy.logs).toContain("not the cross-SDK protocol policy hash");
      expect(legacy.logs).toContain("Status:    VERIFIED");

      const fabricated = await run(signWithHash(makeConstitution(), "ab".repeat(32), "2026-02-02T00:00:00.000Z"), "fab.yaml");
      expect(fabricated.code).toBe(1);
      expect(fabricated.logs).not.toContain("VERIFIED");
      expect(fabricated.errs).toContain("does not match the constitution content");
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
    function keyFiles(name: string) {
      const kp = generateKeypair();
      const keyPath = join(tmpDir, `${name}.key`);
      const pubPath = join(tmpDir, `${name}.pub`);
      writeFileSync(keyPath, exportPrivateKeyPem(kp.privateKey));
      writeFileSync(pubPath, exportPublicKeyPem(kp.publicKey));
      return { kp, keyPath, pubPath };
    }

    async function captured(fn: () => Promise<void>): Promise<{ exitCode: number; out: string }> {
      const lines: string[] = [];
      const origLog = console.log;
      const origErr = console.error;
      console.log = (...args: unknown[]) => lines.push(args.join(" "));
      console.error = (...args: unknown[]) => lines.push(args.join(" "));
      process.exitCode = 0;
      try {
        await fn();
      } finally {
        console.log = origLog;
        console.error = origErr;
      }
      const exitCode = Number(process.exitCode ?? 0);
      process.exitCode = 0;
      return { exitCode, out: lines.join("\n") };
    }

    function signedFixture(name = "constitution") {
      const author = keyFiles(`${name}-author`);
      const a = keyFiles(`${name}-approver-a`);
      const b = keyFiles(`${name}-approver-b`);
      const constPath = join(tmpDir, `${name}.yaml`);
      saveConstitution(
        signConstitution(makeConstitution(), author.kp.privateKey, "test@sanna.dev"),
        constPath,
      );
      const approvalFile = join(tmpDir, `${name}.approval.json`);
      return { author, a, b, constPath, approvalFile };
    }

    /**
     * Without trustedAuthorKey: a historical receipt whose constitution_ref
     * carries only document_id/policy_hash. With it: the producer's
     * constitution_ref (buildReceiptConstitutionRef, as the MCP server emits),
     * including the author-signature reference to the exact revision.
     */
    function writeReceiptFor(constPath: string, trustedAuthorKey?: KeyObject): string {
      const constitution_ref = trustedAuthorKey
        ? buildReceiptConstitutionRef(loadConstitution(constPath), trustedAuthorKey)
        : {
            document_id: "cli-test-agent/1.0",
            policy_hash: loadConstitution(constPath).policy_hash,
            version: "1.0",
          };
      const receipt = generateReceipt({
        correlation_id: "approval-verify",
        inputs: { q: "test" },
        outputs: { r: "result" },
        checks: [{ check_id: "C1", passed: true, severity: "info", evidence: null }],
        constitution_ref,
      });
      // Receipt signed by a separate receipt key; its public key sits next to it.
      const receiptKey = generateKeypair();
      signReceipt(receipt as unknown as Record<string, unknown>, receiptKey.privateKey, "test");
      const receiptPath = join(tmpDir, `receipt-${Math.random().toString(16).slice(2)}.json`);
      writeFileSync(receiptPath, JSON.stringify(receipt, null, 2));
      writeFileSync(`${receiptPath}.pub`, exportPublicKeyPem(receiptKey.publicKey));
      return receiptPath;
    }

    async function verifyJson(
      receiptPath: string,
      opts: Record<string, unknown>,
    ): Promise<{ exitCode: number; result: Record<string, unknown> }> {
      const { runVerify } = await import("../src/commands/verify.js");
      const { exitCode, out } = await captured(() =>
        runVerify(receiptPath, {
          format: "json",
          publicKey: `${receiptPath}.pub`,
          ...opts,
        } as Parameters<typeof runVerify>[1]),
      );
      return { exitCode, result: JSON.parse(out) as Record<string, unknown> };
    }

    it("approves a signed constitution with a trusted author key (quorum 1)", async () => {
      const { runApprove } = await import("../src/commands/approve.js");
      const { author, a, constPath, approvalFile } = signedFixture();

      const r = await captured(() => runApprove(constPath, {
        privateKey: a.keyPath,
        authorPublicKey: author.pubPath,
        approverPublicKey: [a.pubPath],
        approvalFile,
      }));
      expect(r.exitCode).toBe(0);

      const env = JSON.parse(readFileSync(approvalFile, "utf-8"));
      expect(env.format).toBe(APPROVAL_ENVELOPE_FORMAT);
      expect(env.status).toBe("approved");
      expect(env.approvals.length).toBe(1);
      const v = verifyConstitutionApproval(
        env, loadConstitution(constPath), author.kp.publicKey, [a.kp.publicKey],
      );
      expect(v.accepted).toBe(true);
    });

    it("rejects an unsigned constitution", async () => {
      const { runApprove } = await import("../src/commands/approve.js");
      const a = keyFiles("unsigned-approver");
      const constPath = join(tmpDir, "unsigned.yaml");
      saveConstitution(makeConstitution(), constPath);
      const approvalFile = join(tmpDir, "unsigned.approval.json");

      const r = await captured(() => runApprove(constPath, {
        privateKey: a.keyPath,
        authorPublicKey: a.pubPath,
        approverPublicKey: [a.pubPath],
        approvalFile,
      }));
      expect(r.exitCode).toBe(1);
      expect(existsSync(approvalFile)).toBe(false);
    });

    it("requires a trusted author key independent of the document", async () => {
      const { runApprove } = await import("../src/commands/approve.js");
      const { a, constPath, approvalFile } = signedFixture();
      const r = await captured(() => runApprove(constPath, {
        privateKey: a.keyPath,
        approverPublicKey: [a.pubPath],
        approvalFile,
      } as Parameters<typeof runApprove>[1]));
      expect(r.exitCode).toBe(1);
      expect(existsSync(approvalFile)).toBe(false);
    });

    it("refuses when the author signature does not verify under the trusted key", async () => {
      const { runApprove } = await import("../src/commands/approve.js");
      const { a, constPath, approvalFile } = signedFixture();
      const impostor = keyFiles("impostor");
      const r = await captured(() => runApprove(constPath, {
        privateKey: a.keyPath,
        authorPublicKey: impostor.pubPath,
        approverPublicKey: [a.pubPath],
        approvalFile,
      }));
      expect(r.exitCode).toBe(1);
      expect(r.out).toMatch(/author/i);
      expect(existsSync(approvalFile)).toBe(false);
    });

    it("honest sequential quorum=2 with two distinct trusted keys: pending then verified", async () => {
      const { runApprove } = await import("../src/commands/approve.js");
      const { author, a, b, constPath, approvalFile } = signedFixture();
      const trusted = [a.pubPath, b.pubPath];

      let r = await captured(() => runApprove(constPath, {
        privateKey: a.keyPath,
        authorPublicKey: author.pubPath,
        approverPublicKey: trusted,
        requiredApprovals: "2",
        approvalFile,
      }));
      expect(r.exitCode).toBe(0);
      let env = JSON.parse(readFileSync(approvalFile, "utf-8"));
      expect(env.status).toBe("pending");
      expect(env.approvals.length).toBe(1);

      const receiptPath = writeReceiptFor(constPath, author.kp.publicKey);
      const pendingVerify = await verifyJson(receiptPath, {
        constitution: constPath,
        constitutionPublicKey: author.pubPath,
        approverPublicKey: trusted,
        approvalFile,
      });
      expect(pendingVerify.exitCode).toBe(1);
      expect(pendingVerify.result.approval_valid).toBe(false);

      // Second approver reuses the authenticated terms (no quorum flag needed).
      r = await captured(() => runApprove(constPath, {
        privateKey: b.keyPath,
        authorPublicKey: author.pubPath,
        approverPublicKey: trusted,
        approvalFile,
      }));
      expect(r.exitCode).toBe(0);
      env = JSON.parse(readFileSync(approvalFile, "utf-8"));
      expect(env.status).toBe("approved");
      expect(env.approvals.length).toBe(2);

      const ok = await verifyJson(receiptPath, {
        constitution: constPath,
        constitutionPublicKey: author.pubPath,
        approverPublicKey: trusted,
        approvalFile,
      });
      expect(ok.result.approval_valid).toBe(true);
      expect(ok.result.constitution_valid).toBe(true);
      expect((ok.result.approval_chain as any).verdict).toBe("verified_chain");
      expect(ok.exitCode).toBe(0);

      // A historical receipt with only policy_hash is never reported as part
      // of the approved chain, even though the approval itself is authentic.
      const historical = await verifyJson(writeReceiptFor(constPath), {
        constitution: constPath,
        constitutionPublicKey: author.pubPath,
        approverPublicKey: trusted,
        approvalFile,
      });
      expect(historical.result.approval_valid).toBe(true);
      expect((historical.result.approval_chain as any).verdict).toBe("missing_linkage");
      expect(historical.exitCode).toBe(1);
    });

    it("refuses a duplicate approval from the same key without rewriting", async () => {
      const { runApprove } = await import("../src/commands/approve.js");
      const { author, a, b, constPath, approvalFile } = signedFixture();
      const opts = {
        privateKey: a.keyPath,
        authorPublicKey: author.pubPath,
        approverPublicKey: [a.pubPath, b.pubPath],
        requiredApprovals: "2",
        approvalFile,
      };
      expect((await captured(() => runApprove(constPath, opts))).exitCode).toBe(0);
      const before = readFileSync(approvalFile, "utf-8");

      // Retrying the same command must not double-count the same key.
      const r = await captured(() => runApprove(constPath, opts));
      expect(r.exitCode).toBe(1);
      expect(r.out).toMatch(/already/i);
      expect(readFileSync(approvalFile, "utf-8")).toBe(before);
    });

    it("refuses a signer outside the trusted approver set", async () => {
      const { runApprove } = await import("../src/commands/approve.js");
      const { author, a, b, constPath, approvalFile } = signedFixture();
      const r = await captured(() => runApprove(constPath, {
        privateKey: b.keyPath,
        authorPublicKey: author.pubPath,
        approverPublicKey: [a.pubPath],
        approvalFile,
      }));
      expect(r.exitCode).toBe(1);
      expect(existsSync(approvalFile)).toBe(false);
    });

    it("an ordinary policy update requires fresh approval (stale sidecar refused)", async () => {
      const { runApprove } = await import("../src/commands/approve.js");
      const { author, a, constPath, approvalFile } = signedFixture();
      const base = {
        authorPublicKey: author.pubPath,
        approverPublicKey: [a.pubPath],
      };
      expect((await captured(() => runApprove(constPath, {
        ...base, privateKey: a.keyPath, approvalFile,
      }))).exitCode).toBe(0);

      // Ordinary author-signed policy update.
      const updated = loadConstitution(constPath);
      updated.boundaries.push({ id: "B002", description: "New rule", category: "scope", severity: "low" });
      saveConstitution(signConstitution(updated, author.kp.privateKey, "test@sanna.dev"), constPath);
      const before = readFileSync(approvalFile, "utf-8");

      const receiptPath = writeReceiptFor(constPath);
      const stale = await verifyJson(receiptPath, {
        constitution: constPath,
        constitutionPublicKey: author.pubPath,
        approverPublicKey: [a.pubPath],
        approvalFile,
      });
      expect(stale.result.constitution_valid).toBe(true);
      expect(stale.result.approval_valid).toBe(false);
      expect(stale.exitCode).toBe(1);
      expect(JSON.stringify(stale.result.errors)).toMatch(/stale/i);

      const r = await captured(() => runApprove(constPath, {
        ...base, privateKey: a.keyPath, approvalFile,
      }));
      expect(r.exitCode).toBe(1);
      expect(r.out).toMatch(/stale/i);
      expect(readFileSync(approvalFile, "utf-8")).toBe(before);

      // A fresh request for the new revision works.
      const freshFile = join(tmpDir, "fresh.approval.json");
      expect((await captured(() => runApprove(constPath, {
        ...base, privateKey: a.keyPath, approvalFile: freshFile,
      }))).exitCode).toBe(0);
      const fresh = await verifyJson(receiptPath, {
        constitution: constPath,
        constitutionPublicKey: author.pubPath,
        approverPublicKey: [a.pubPath],
        approvalFile: freshFile,
      });
      expect(fresh.result.approval_valid).toBe(true);
    });

    it("refuses expired terms without rewriting, and verify rejects them", async () => {
      const { runApprove } = await import("../src/commands/approve.js");
      const { author, a, b, constPath, approvalFile } = signedFixture();
      const past = new Date(Date.now() - 5 * 3600_000);
      const constitution = loadConstitution(constPath);
      const env = addConstitutionApproval(
        createConstitutionApproval(constitution, author.kp.publicKey, {
          requester: "r", required_approvals: 2, expires_in_hours: 1, now: past,
        }),
        constitution, author.kp.publicKey, a.kp.privateKey, [a.kp.publicKey], { now: past },
      );
      writeFileSync(approvalFile, JSON.stringify(env, null, 2));
      const before = readFileSync(approvalFile, "utf-8");

      const r = await captured(() => runApprove(constPath, {
        privateKey: b.keyPath,
        authorPublicKey: author.pubPath,
        approverPublicKey: [a.pubPath, b.pubPath],
        approvalFile,
      }));
      expect(r.exitCode).toBe(1);
      expect(r.out).toMatch(/expired/i);
      expect(readFileSync(approvalFile, "utf-8")).toBe(before);
    });

    it("refuses tampered terms (lowered quorum) without rewriting", async () => {
      const { runApprove } = await import("../src/commands/approve.js");
      const { author, a, b, constPath, approvalFile } = signedFixture();
      const trusted = [a.pubPath, b.pubPath];
      await captured(() => runApprove(constPath, {
        privateKey: a.keyPath, authorPublicKey: author.pubPath,
        approverPublicKey: trusted, requiredApprovals: "2", approvalFile,
      }));
      const env = JSON.parse(readFileSync(approvalFile, "utf-8"));
      env.terms.required_approvals = 1;
      env.status = "approved";
      writeFileSync(approvalFile, JSON.stringify(env, null, 2));
      const before = readFileSync(approvalFile, "utf-8");

      const r = await captured(() => runApprove(constPath, {
        privateKey: b.keyPath, authorPublicKey: author.pubPath,
        approverPublicKey: trusted, approvalFile,
      }));
      expect(r.exitCode).toBe(1);
      expect(readFileSync(approvalFile, "utf-8")).toBe(before);

      const v = await verifyJson(writeReceiptFor(constPath), {
        constitution: constPath,
        constitutionPublicKey: author.pubPath,
        approverPublicKey: trusted,
        approvalFile,
      });
      expect(v.result.approval_valid).toBe(false);
      expect(v.exitCode).toBe(1);
    });

    it("refuses explicit terms that conflict with the authenticated request", async () => {
      const { runApprove } = await import("../src/commands/approve.js");
      const { author, a, b, constPath, approvalFile } = signedFixture();
      const trusted = [a.pubPath, b.pubPath];
      await captured(() => runApprove(constPath, {
        privateKey: a.keyPath, authorPublicKey: author.pubPath,
        approverPublicKey: trusted, requiredApprovals: "2", approvalFile,
      }));
      const before = readFileSync(approvalFile, "utf-8");
      const r = await captured(() => runApprove(constPath, {
        privateKey: b.keyPath, authorPublicKey: author.pubPath,
        approverPublicKey: trusted, requiredApprovals: "1", approvalFile,
      }));
      expect(r.exitCode).toBe(1);
      expect(readFileSync(approvalFile, "utf-8")).toBe(before);
    });

    it("refuses a legacy sidecar (diagnostics only) in approve and verify", async () => {
      const { runApprove } = await import("../src/commands/approve.js");
      const { author, a, constPath, approvalFile } = signedFixture();
      const legacy = createApprovalRequest(loadConstitution(constPath).policy_hash!, "r");
      signApproval(legacy, a.kp.privateKey);
      writeFileSync(approvalFile, JSON.stringify(legacy, null, 2));
      const before = readFileSync(approvalFile, "utf-8");

      const r = await captured(() => runApprove(constPath, {
        privateKey: a.keyPath, authorPublicKey: author.pubPath,
        approverPublicKey: [a.pubPath], approvalFile,
      }));
      expect(r.exitCode).toBe(1);
      expect(r.out).toMatch(/legacy/i);
      expect(readFileSync(approvalFile, "utf-8")).toBe(before);

      const v = await verifyJson(writeReceiptFor(constPath), {
        constitution: constPath,
        constitutionPublicKey: author.pubPath,
        approverPublicKey: [a.pubPath],
        approvalFile,
      });
      expect(v.result.approval_valid).toBe(false);
      expect(v.exitCode).toBe(1);
    });

    it("does not accept a legacy approval block embedded in a receipt", async () => {
      const { author, a, constPath } = signedFixture();
      const legacy = createApprovalRequest(loadConstitution(constPath).policy_hash!, "r");
      signApproval(legacy, a.kp.privateKey);
      const receiptPath = writeReceiptFor(constPath);
      const receipt = JSON.parse(readFileSync(receiptPath, "utf-8"));
      receipt.constitution_ref.constitution_approval = legacy;
      delete receipt.receipt_signature;
      const receiptKey = generateKeypair();
      signReceipt(receipt, receiptKey.privateKey, "test");
      writeFileSync(receiptPath, JSON.stringify(receipt, null, 2));
      writeFileSync(`${receiptPath}.pub`, exportPublicKeyPem(receiptKey.publicKey));

      const v = await verifyJson(receiptPath, {
        constitution: constPath,
        constitutionPublicKey: author.pubPath,
        approverPublicKey: [a.pubPath],
      });
      expect(v.result.approval_valid).toBe(false);
      expect(v.exitCode).toBe(1);
    });

    describe("receipt → exact revision → approval chain", () => {
      async function approvedFixture(name: string) {
        const { runApprove } = await import("../src/commands/approve.js");
        const fx = signedFixture(name);
        const r = await captured(() => runApprove(fx.constPath, {
          privateKey: fx.a.keyPath,
          authorPublicKey: fx.author.pubPath,
          approverPublicKey: [fx.a.pubPath],
          approvalFile: fx.approvalFile,
        }));
        expect(r.exitCode).toBe(0);
        const chainOpts = {
          constitution: fx.constPath,
          constitutionPublicKey: fx.author.pubPath,
          approverPublicKey: [fx.a.pubPath],
          approvalFile: fx.approvalFile,
        };
        return { ...fx, chainOpts };
      }

      it("verified chain: authenticated receipt names the exact approved revision", async () => {
        const fx = await approvedFixture("chain-ok");
        const v = await verifyJson(writeReceiptFor(fx.constPath, fx.author.kp.publicKey), fx.chainOpts);
        expect(v.exitCode).toBe(0);
        expect(v.result.valid).toBe(true);
        expect(v.result.receipt_valid).toBe(true);
        expect(v.result.approval_valid).toBe(true);
        const chain = v.result.approval_chain as any;
        expect(chain.verdict).toBe("verified_chain");
        expect(chain.approval_state).toBe("approved");
        expect(chain.linkage.verdict).toBe("verified");
        expect(chain.linkage.linked).toBe(true);
        expect(chain.linkage.receipt_signature_verified).toBe(true);
        expect(chain.linkage.reference.key_id).toBe(getKeyId(fx.author.kp.publicKey));
        expect(chain.linkage.reference.scheme).toBe("constitution_sig_v2");
        expect(chain.linkage.current_revision.revision_digest).toBe(
          JSON.parse(readFileSync(fx.approvalFile, "utf-8")).terms.revision.revision_digest,
        );
      });

      it("historical receipt without a revision reference: inspectable, approval authentic, chain missing", async () => {
        const fx = await approvedFixture("chain-historical");
        const receiptPath = writeReceiptFor(fx.constPath);
        const v = await verifyJson(receiptPath, fx.chainOpts);
        expect(v.result.receipt_valid).toBe(true);
        expect(v.result.approval_valid).toBe(true);
        const chain = v.result.approval_chain as any;
        expect(chain.verdict).toBe("missing_linkage");
        expect(chain.linkage.verdict).toBe("missing_reference");
        expect(chain.linkage.linked).toBe(false);
        expect(v.result.valid).toBe(false);
        expect(v.exitCode).toBe(1);
        expect(JSON.stringify(v.result.errors)).toMatch(/missing_linkage/);

        // Backward inspection: the summary names the verdict instead of failing opaquely.
        const { runVerify } = await import("../src/commands/verify.js");
        const summary = await captured(() => runVerify(receiptPath, {
          ...fx.chainOpts, publicKey: `${receiptPath}.pub`,
        }));
        expect(summary.exitCode).toBe(1);
        expect(summary.out).toContain("Approval:     VALID");
        expect(summary.out).toContain("Approval chain: missing_linkage (receipt linkage: missing_reference)");

        // Receipt-only verification of the same historical receipt is unaffected.
        const plain = await verifyJson(receiptPath, {});
        expect(plain.exitCode).toBe(0);
        expect(plain.result.valid).toBe(true);
        expect(plain.result.approval_chain).toBeNull();
      });

      it("never claims linkage without the trusted receipt key", async () => {
        const fx = await approvedFixture("chain-nokey");
        const receiptPath = writeReceiptFor(fx.constPath, fx.author.kp.publicKey);

        const noKey = await verifyJson(receiptPath, { ...fx.chainOpts, publicKey: undefined });
        expect(noKey.result.approval_valid).toBe(true);
        expect((noKey.result.approval_chain as any).verdict).toBe("unauthenticated_linkage");
        expect((noKey.result.approval_chain as any).linkage.reference_matches_current).toBe(true);
        expect(noKey.exitCode).toBe(1);

        const other = keyFiles("chain-other-receipt-key");
        const wrongKey = await verifyJson(receiptPath, { ...fx.chainOpts, publicKey: other.pubPath });
        expect(wrongKey.result.receipt_valid).toBe(false);
        expect((wrongKey.result.approval_chain as any).verdict).toBe("unauthenticated_linkage");
        expect(wrongKey.exitCode).toBe(1);
      });

      it("copying the author signature into a signed historical receipt does not create linkage", async () => {
        const fx = await approvedFixture("chain-forged");
        const receiptPath = writeReceiptFor(fx.constPath);
        const receipt = JSON.parse(readFileSync(receiptPath, "utf-8"));
        Object.assign(
          receipt.constitution_ref,
          buildReceiptConstitutionRef(loadConstitution(fx.constPath), fx.author.kp.publicKey),
        );
        writeFileSync(receiptPath, JSON.stringify(receipt, null, 2));

        const v = await verifyJson(receiptPath, fx.chainOpts);
        expect(v.result.receipt_valid).toBe(false);
        expect((v.result.approval_chain as any).verdict).toBe("unauthenticated_linkage");
        expect(v.exitCode).toBe(1);
      });

      it("receipt bound to a superseded revision is mismatched against the fresh approval", async () => {
        const { runApprove } = await import("../src/commands/approve.js");
        const fx = await approvedFixture("chain-superseded");
        const oldReceipt = writeReceiptFor(fx.constPath, fx.author.kp.publicKey);

        // Ordinary author-signed update, then a fresh approval for the new revision.
        const updated = loadConstitution(fx.constPath);
        updated.boundaries.push({ id: "B002", description: "New rule", category: "scope", severity: "low" });
        saveConstitution(signConstitution(updated, fx.author.kp.privateKey, "test@sanna.dev"), fx.constPath);
        const freshFile = join(tmpDir, "chain-superseded-fresh.approval.json");
        expect((await captured(() => runApprove(fx.constPath, {
          privateKey: fx.a.keyPath,
          authorPublicKey: fx.author.pubPath,
          approverPublicKey: [fx.a.pubPath],
          approvalFile: freshFile,
        }))).exitCode).toBe(0);

        const mismatched = await verifyJson(oldReceipt, { ...fx.chainOpts, approvalFile: freshFile });
        expect(mismatched.result.receipt_valid).toBe(true);
        expect(mismatched.result.approval_valid).toBe(true);
        const chain = mismatched.result.approval_chain as any;
        expect(chain.verdict).toBe("mismatched_linkage");
        expect(chain.linkage.verdict).toBe("mismatched");
        expect(chain.linkage.receipt_signature_verified).toBe(true);
        expect(JSON.stringify(chain.linkage.errors)).toMatch(/signature does not match/);
        expect(mismatched.exitCode).toBe(1);

        // The old sidecar is stale against the current document and refused outright.
        const stale = await verifyJson(oldReceipt, fx.chainOpts);
        expect(stale.result.approval_valid).toBe(false);
        expect((stale.result.approval_chain as any).verdict).toBe("approval_not_accepted");
        expect((stale.result.approval_chain as any).approval_state).toBe("stale");
        expect(stale.exitCode).toBe(1);

        // A receipt produced under the new revision links to the fresh approval.
        const fresh = await verifyJson(
          writeReceiptFor(fx.constPath, fx.author.kp.publicKey),
          { ...fx.chainOpts, approvalFile: freshFile },
        );
        expect((fresh.result.approval_chain as any).verdict).toBe("verified_chain");
        expect(fresh.exitCode).toBe(0);
      });

      it("rejects an approval envelope embedded in the receipt cleanly", async () => {
        const fx = await approvedFixture("chain-embedded");
        const receiptPath = writeReceiptFor(fx.constPath, fx.author.kp.publicKey);
        const receipt = JSON.parse(readFileSync(receiptPath, "utf-8"));
        receipt.constitution_ref.constitution_approval = JSON.parse(readFileSync(fx.approvalFile, "utf-8"));
        delete receipt.receipt_signature;
        const receiptKey = generateKeypair();
        signReceipt(receipt, receiptKey.privateKey, "test");
        writeFileSync(receiptPath, JSON.stringify(receipt, null, 2));
        writeFileSync(`${receiptPath}.pub`, exportPublicKeyPem(receiptKey.publicKey));

        const embeddedOnly = await verifyJson(receiptPath, {
          constitution: fx.constPath,
          constitutionPublicKey: fx.author.pubPath,
          approverPublicKey: [fx.a.pubPath],
        });
        expect(embeddedOnly.result.approval_valid).toBe(false);
        expect((embeddedOnly.result.approval_chain as any).verdict).toBe("unsupported_approval_claim");
        expect(JSON.stringify(embeddedOnly.result.errors)).toMatch(/not supported by the pinned receipt schema/);
        expect(embeddedOnly.exitCode).toBe(1);

        // With the real sidecar supplied, the embedded claim is ignored, not trusted.
        const withSidecar = await verifyJson(receiptPath, fx.chainOpts);
        expect(JSON.stringify(withSidecar.result.warnings)).toMatch(/Ignoring approval envelope embedded/);
        expect((withSidecar.result.approval_chain as any).verdict).toBe("verified_chain");
        expect(withSidecar.exitCode).toBe(0);
      });
    });

    it("verify refuses sidecar acceptance without a trusted author key", async () => {
      const { runApprove } = await import("../src/commands/approve.js");
      const { author, a, constPath, approvalFile } = signedFixture();
      await captured(() => runApprove(constPath, {
        privateKey: a.keyPath, authorPublicKey: author.pubPath,
        approverPublicKey: [a.pubPath], approvalFile,
      }));
      const v = await verifyJson(writeReceiptFor(constPath), {
        constitution: constPath,
        approverPublicKey: [a.pubPath],
        approvalFile,
      });
      expect(v.result.approval_valid).toBe(false);
      expect(v.exitCode).toBe(1);
    });

    it.each(["0", "-1", "1.5", "abc", "2x"])("rejects invalid --required-approvals %s", async (n) => {
      const { runApprove } = await import("../src/commands/approve.js");
      const { author, a, constPath, approvalFile } = signedFixture();
      const r = await captured(() => runApprove(constPath, {
        privateKey: a.keyPath, authorPublicKey: author.pubPath,
        approverPublicKey: [a.pubPath], requiredApprovals: n, approvalFile,
      }));
      expect(r.exitCode).toBe(1);
      expect(existsSync(approvalFile)).toBe(false);
    });

    it("refuses a v1-signed constitution with re-sign guidance", async () => {
      const { runApprove } = await import("../src/commands/approve.js");
      const author = keyFiles("v1-author");
      const a = keyFiles("v1-approver");
      const constPath = join(tmpDir, "v1.yaml");
      saveConstitution(
        signConstitution(makeConstitution(), author.kp.privateKey, "test@sanna.dev", 1),
        constPath,
      );
      const approvalFile = join(tmpDir, "v1.approval.json");
      const r = await captured(() => runApprove(constPath, {
        privateKey: a.keyPath, authorPublicKey: author.pubPath,
        approverPublicKey: [a.pubPath], approvalFile,
      }));
      expect(r.exitCode).toBe(1);
      expect(r.out).toMatch(/constitution_sig_v2/);
      expect(r.out).toMatch(/sanna sign/);
      expect(existsSync(approvalFile)).toBe(false);
    });

    describe("sidecar path aliasing", () => {
      it.each(["same", "symlink", "hardlink"])("refuses a sidecar that aliases the constitution (%s)", async (kind) => {
        const { runApprove } = await import("../src/commands/approve.js");
        const { author, a, constPath } = signedFixture(`alias-${kind}`);
        const before = readFileSync(constPath, "utf-8");
        let approvalFile = constPath;
        if (kind === "symlink") {
          approvalFile = join(tmpDir, `alias-${kind}.approval.json`);
          symlinkSync(constPath, approvalFile);
        } else if (kind === "hardlink") {
          approvalFile = join(tmpDir, `alias-${kind}.approval.json`);
          linkSync(constPath, approvalFile);
        }
        const r = await captured(() => runApprove(constPath, {
          privateKey: a.keyPath, authorPublicKey: author.pubPath,
          approverPublicKey: [a.pubPath], approvalFile,
        }));
        expect(r.exitCode).toBe(1);
        expect(r.out).toMatch(/alias/i);
        expect(readFileSync(constPath, "utf-8")).toBe(before);
      });
    });

    describe("concurrent signers", () => {
      it("waits for a held sidecar lock and re-reads, so a concurrent approval is not lost", async () => {
        const { runApprove } = await import("../src/commands/approve.js");
        const { author, a, b, constPath, approvalFile } = signedFixture("lock-wait");
        const c = keyFiles("lock-wait-approver-c");
        const trusted = [a.pubPath, b.pubPath, c.pubPath];
        const trustedKeys = [a.kp.publicKey, b.kp.publicKey, c.kp.publicKey];

        expect((await captured(() => runApprove(constPath, {
          privateKey: a.keyPath, authorPublicKey: author.pubPath,
          approverPublicKey: trusted, requiredApprovals: "3", approvalFile,
        }))).exitCode).toBe(0);

        // Signer B holds the sidecar lock while C starts.
        const lockPath = `${approvalFile}.lock`;
        writeFileSync(lockPath, "held-by-test", { flag: "wx" });
        const pending = captured(() => runApprove(constPath, {
          privateKey: c.keyPath, authorPublicKey: author.pubPath,
          approverPublicKey: trusted, approvalFile, lockTimeoutMs: 10_000,
        }));
        await new Promise((r) => setTimeout(r, 200));

        // B's independently valid transaction completes, then B releases.
        const constitution = loadConstitution(constPath);
        const withB = addConstitutionApproval(
          JSON.parse(readFileSync(approvalFile, "utf-8")),
          constitution, author.kp.publicKey, b.kp.privateKey, trustedKeys,
        );
        writeFileSync(approvalFile, JSON.stringify(withB, null, 2));
        unlinkSync(lockPath);

        const r = await pending;
        expect(r.exitCode).toBe(0);
        const env = JSON.parse(readFileSync(approvalFile, "utf-8"));
        expect(new Set(env.approvals.map((x: { approver_key_id: string }) => x.approver_key_id)))
          .toEqual(new Set([a.kp.keyId, b.kp.keyId, c.kp.keyId]));
        expect(verifyConstitutionApproval(env, constitution, author.kp.publicKey, trustedKeys).accepted).toBe(true);
        expect(existsSync(lockPath)).toBe(false);
      });

      it("times out on a held lock without writing or removing the other holder's lock", async () => {
        const { runApprove } = await import("../src/commands/approve.js");
        const { author, a, b, constPath, approvalFile } = signedFixture("lock-timeout");
        const trusted = [a.pubPath, b.pubPath];
        await captured(() => runApprove(constPath, {
          privateKey: a.keyPath, authorPublicKey: author.pubPath,
          approverPublicKey: trusted, requiredApprovals: "2", approvalFile,
        }));
        const before = readFileSync(approvalFile, "utf-8");
        const lockPath = `${approvalFile}.lock`;
        writeFileSync(lockPath, "held-by-test", { flag: "wx" });

        const r = await captured(() => runApprove(constPath, {
          privateKey: b.keyPath, authorPublicKey: author.pubPath,
          approverPublicKey: trusted, approvalFile, lockTimeoutMs: 150,
        }));
        expect(r.exitCode).toBe(1);
        expect(r.out).toMatch(/retry/i);
        expect(readFileSync(approvalFile, "utf-8")).toBe(before);
        expect(readFileSync(lockPath, "utf-8")).toBe("held-by-test");
      });

      it("public CLI: parallel signer processes never lose a successful approval", async () => {
        const repoRoot = resolve(import.meta.dirname, "../../..");
        const cliEntry = resolve(import.meta.dirname, "../src/index.ts");
        const { author, constPath, approvalFile } = signedFixture("parallel");
        const signers = [0, 1, 2, 3].map((i) => keyFiles(`parallel-signer-${i}`));
        const trustedArgs = signers.flatMap((s) => ["--approver-public-key", s.pubPath]);

        const runCli = (signer: (typeof signers)[number]) =>
          new Promise<{ code: number | null; out: string }>((done) => {
            const child = spawn(process.execPath, [
              "--import", "tsx", cliEntry, "approve", constPath,
              "--private-key", signer.keyPath,
              "--author-public-key", author.pubPath,
              ...trustedArgs,
              "--required-approvals", String(signers.length),
              "--approval-file", approvalFile,
            ], { cwd: repoRoot });
            let out = "";
            child.stdout.on("data", (d) => { out += String(d); });
            child.stderr.on("data", (d) => { out += String(d); });
            child.on("close", (code) => done({ code, out }));
          });

        const results = await Promise.all(signers.map((s) => runCli(s)));
        // A competing call may fail only with an explicit retry instruction;
        // it is then retried explicitly.
        for (const [i, res] of results.entries()) {
          if (res.code !== 0) {
            expect(res.out).toMatch(/retry/i);
            const again = await runCli(signers[i]);
            expect(again.code, again.out).toBe(0);
          }
        }

        const env = JSON.parse(readFileSync(approvalFile, "utf-8"));
        expect(new Set(env.approvals.map((x: { approver_key_id: string }) => x.approver_key_id)))
          .toEqual(new Set(signers.map((s) => s.kp.keyId)));
        const v = verifyConstitutionApproval(
          env, loadConstitution(constPath), author.kp.publicKey, signers.map((s) => s.kp.publicKey),
        );
        expect(v.accepted).toBe(true);
        expect(existsSync(`${approvalFile}.lock`)).toBe(false);
      }, 120_000);
    });

    it.each(["0", "-2", "abc"])("rejects invalid --expires-in-hours %s", async (h) => {
      const { runApprove } = await import("../src/commands/approve.js");
      const { author, a, constPath, approvalFile } = signedFixture();
      const r = await captured(() => runApprove(constPath, {
        privateKey: a.keyPath, authorPublicKey: author.pubPath,
        approverPublicKey: [a.pubPath], expiresInHours: h, approvalFile,
      }));
      expect(r.exitCode).toBe(1);
      expect(existsSync(approvalFile)).toBe(false);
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
