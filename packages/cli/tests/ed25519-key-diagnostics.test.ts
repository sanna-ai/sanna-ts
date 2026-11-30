/**
 * CLI diagnostics for a legitimately configured non-Ed25519 key.
 *
 * Sanna signatures are Ed25519 only. When an operator points a command at an
 * RSA or ECDSA key file, the command must refuse with a clean, actionable
 * error (exit code 1, no stack trace, nothing written) instead of signing or
 * verifying with the wrong algorithm.
 */

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, rmSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { generateKeyPairSync } from "node:crypto";
import {
  generateKeypair,
  exportPrivateKeyPem,
  exportPublicKeyPem,
  signConstitution,
  saveConstitution,
  generateReceipt,
  signReceipt,
  loadConstitution,
  createConstitutionApproval,
  addConstitutionApproval,
  buildReceiptConstitutionRef,
} from "@sanna-ai/core";
import type { Constitution } from "@sanna-ai/core";

function makeConstitution(): Constitution {
  return {
    schema_version: "1.0.0",
    identity: {
      agent_name: "cli-keyalg-agent",
      domain: "testing",
      description: "CLI key algorithm agent",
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
    boundaries: [{ id: "B001", description: "Test", category: "scope", severity: "medium" }],
    trust_tiers: { autonomous: [], requires_approval: [], prohibited: [] },
    halt_conditions: [],
    invariants: [{ id: "INV_NO_FABRICATION", rule: "No fabrication", enforcement: "halt", check: null }],
    policy_hash: null,
    authority_boundaries: null,
    trusted_sources: null,
  };
}

async function capture(fn: () => Promise<void>): Promise<{ logs: string[]; errs: string[]; exitCode: number }> {
  const logs: string[] = [];
  const errs: string[] = [];
  const origLog = console.log;
  const origErr = console.error;
  console.log = (...args: unknown[]) => logs.push(args.join(" "));
  console.error = (...args: unknown[]) => errs.push(args.join(" "));
  process.exitCode = 0;
  try {
    await fn();
  } finally {
    console.log = origLog;
    console.error = origErr;
  }
  const exitCode = Number(process.exitCode ?? 0);
  process.exitCode = 0;
  return { logs, errs, exitCode };
}

describe("CLI refuses non-Ed25519 key files with actionable diagnostics", () => {
  let dir: string;
  let ecKeyPath: string;
  let ecPubPath: string;
  let rsaPubPath: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "sanna-cli-keyalg-"));
    const ec = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
    ecKeyPath = join(dir, "operator-ec.key");
    ecPubPath = join(dir, "operator-ec.pub");
    rsaPubPath = join(dir, "operator-rsa.pub");
    writeFileSync(ecKeyPath, ec.privateKey.export({ type: "pkcs8", format: "pem" }) as string);
    writeFileSync(ecPubPath, ec.publicKey.export({ type: "spki", format: "pem" }) as string);
    writeFileSync(rsaPubPath, rsa.publicKey.export({ type: "spki", format: "pem" }) as string);
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it("sign: refuses an ECDSA private key and leaves the constitution untouched", async () => {
    const { runSign } = await import("../src/commands/sign.js");
    const constPath = join(dir, "constitution.yaml");
    saveConstitution(makeConstitution(), constPath);
    const before = readFileSync(constPath, "utf-8");

    const out = await capture(() => runSign(constPath, { privateKey: ecKeyPath }));

    expect(out.exitCode).toBe(1);
    const msg = out.errs.join("\n");
    expect(msg).toContain("--private-key");
    expect(msg).toContain("must be an Ed25519 private key");
    expect(msg).toContain("algorithm 'ec'");
    expect(msg).toContain("sanna keygen");
    expect(readFileSync(constPath, "utf-8")).toBe(before);
  });

  it("generate: refuses an ECDSA signing key and writes no receipt", async () => {
    const { runGenerate } = await import("../src/commands/generate.js");
    const tracePath = join(dir, "trace.json");
    const outPath = join(dir, "receipt.json");
    writeFileSync(tracePath, JSON.stringify({ inputs: { query: "q" }, outputs: { response: "r" } }));

    const out = await capture(() => runGenerate(tracePath, { signingKey: ecKeyPath, output: outPath }));

    expect(out.exitCode).toBe(1);
    expect(out.errs.join("\n")).toMatch(/--signing-key.*must be an Ed25519 private key/);
    expect(existsSync(outPath)).toBe(false);
  });

  it("verify: reports an RSA --public-key as a key configuration error", async () => {
    const { runVerify } = await import("../src/commands/verify.js");
    const kp = generateKeypair();
    const receipt = generateReceipt({
      correlation_id: "cli-keyalg",
      inputs: { query: "q" },
      outputs: { response: "r" },
      checks: [],
    }) as unknown as Record<string, unknown>;
    signReceipt(receipt, kp.privateKey, "operator");
    const receiptPath = join(dir, "receipt.json");
    writeFileSync(receiptPath, JSON.stringify(receipt));

    const out = await capture(() => runVerify(receiptPath, { publicKey: rsaPubPath }));

    expect(out.exitCode).toBe(1);
    expect(out.errs.join("\n")).toMatch(/--public-key.*must be an Ed25519 public key.*algorithm 'rsa'/);
  });

  describe("verify --format json with a legitimate Ed448 --public-key", () => {
    function writePem(name: string, pem: string): string {
      const p = join(dir, name);
      writeFileSync(p, pem);
      return p;
    }

    function fixture() {
      const operator = generateKeypair();
      const author = generateKeypair();
      const approver = generateKeypair();
      const ed448 = generateKeyPairSync("ed448");

      const constPath = join(dir, "signed.yaml");
      saveConstitution(signConstitution(makeConstitution(), author.privateKey, "test@sanna.dev"), constPath);
      const constitution = loadConstitution(constPath);

      const receipt = generateReceipt({
        correlation_id: "cli-ed448-json",
        constitution_ref: buildReceiptConstitutionRef(constitution, author.publicKey),
        inputs: { q: "test" },
        outputs: { r: "result" },
        checks: [{ check_id: "C1", passed: true, severity: "info", evidence: null }],
      }) as unknown as Record<string, unknown>;
      signReceipt(receipt, operator.privateKey, "operator");
      const receiptPath = writePem("receipt.json", JSON.stringify(receipt));

      const env = addConstitutionApproval(
        createConstitutionApproval(constitution, author.publicKey, { requester: "r" }),
        constitution, author.publicKey, approver.privateKey, [approver.publicKey],
      );
      const approvalFile = writePem("approval.json", JSON.stringify(env, null, 2));

      return {
        receiptPath,
        constPath,
        approvalFile,
        operatorPub: writePem("operator.pub", exportPublicKeyPem(operator.publicKey)),
        authorPub: writePem("author.pub", exportPublicKeyPem(author.publicKey)),
        approverPub: writePem("approver.pub", exportPublicKeyPem(approver.publicKey)),
        ed448Pub: writePem("operator-ed448.pub", ed448.publicKey.export({ type: "spki", format: "pem" }) as string),
      };
    }

    it("still emits the JSON document, exits 1, names the key and reports approval independently", async () => {
      const { runVerify } = await import("../src/commands/verify.js");
      const f = fixture();

      const out = await capture(() =>
        runVerify(f.receiptPath, {
          publicKey: f.ed448Pub,
          constitution: f.constPath,
          constitutionPublicKey: f.authorPub,
          approverPublicKey: [f.approverPub],
          approvalFile: f.approvalFile,
          format: "json",
        }),
      );

      expect(out.exitCode).toBe(1);
      const doc = JSON.parse(out.logs.join("\n"));
      expect(doc.valid).toBe(false);
      expect(doc.checks_performed).toEqual(expect.arrayContaining(["signature", "constitution_chain", "approval_chain"]));
      expect(doc.errors.join("\n")).toMatch(/--public-key.*must be an Ed25519 public key.*algorithm 'ed448'/);
      expect(doc.warnings.join("\n")).not.toContain("no public key provided");
      // The standalone approval is evaluated on its own terms, not suppressed.
      expect(doc.constitution_valid).toBe(true);
      expect(doc.approval_valid).toBe(true);
      // Human diagnostic stays on stderr; stdout is only the JSON document.
      expect(out.errs.join("\n")).toContain("algorithm 'ed448'");
    });

    it("JSON document without approval options still reports the untrusted key", async () => {
      const { runVerify } = await import("../src/commands/verify.js");
      const f = fixture();
      const out = await capture(() => runVerify(f.receiptPath, { publicKey: f.ed448Pub, format: "json" }));
      expect(out.exitCode).toBe(1);
      const doc = JSON.parse(out.logs.join("\n"));
      expect(doc.valid).toBe(false);
      expect(doc.approval_valid).toBeNull();
      expect(doc.errors.some((e: string) => e.includes("'ed448'"))).toBe(true);
    });

    it("ordinary Ed25519 --public-key still verifies (no downgrade)", async () => {
      const { runVerify } = await import("../src/commands/verify.js");
      const f = fixture();
      const out = await capture(() =>
        runVerify(f.receiptPath, {
          publicKey: f.operatorPub,
          constitution: f.constPath,
          constitutionPublicKey: f.authorPub,
          approverPublicKey: [f.approverPub],
          approvalFile: f.approvalFile,
          format: "json",
        }),
      );
      expect(out.errs).toEqual([]);
      const doc = JSON.parse(out.logs.join("\n"));
      expect(doc.errors).toEqual([]);
      expect(doc.checks_performed).toContain("signature");
      expect(doc.approval_valid).toBe(true);
      expect(doc.valid).toBe(true);
      expect(out.exitCode).toBe(0);
    });
  });

  it("verify-constitution: reports an ECDSA --public-key as a key configuration error", async () => {
    const { runVerifyConstitution } = await import("../src/commands/verify-constitution.js");
    const kp = generateKeypair();
    const constPath = join(dir, "signed.yaml");
    saveConstitution(signConstitution(makeConstitution(), kp.privateKey, "test@sanna.dev"), constPath);

    const out = await capture(() => runVerifyConstitution(constPath, { publicKey: ecPubPath }));

    expect(out.exitCode).toBe(1);
    expect(out.errs.join("\n")).toMatch(/--public-key.*must be an Ed25519 public key.*algorithm 'ec'/);
    expect(out.logs.join("\n")).not.toContain("VERIFIED");
  });

  it("sign + verify-constitution still succeed with Ed25519 key files", async () => {
    const { runSign } = await import("../src/commands/sign.js");
    const { runVerifyConstitution } = await import("../src/commands/verify-constitution.js");
    const kp = generateKeypair();
    const keyPath = join(dir, "ed.key");
    const pubPath = join(dir, "ed.pub");
    writeFileSync(keyPath, exportPrivateKeyPem(kp.privateKey));
    writeFileSync(pubPath, exportPublicKeyPem(kp.publicKey));
    const constPath = join(dir, "constitution.yaml");
    saveConstitution(makeConstitution(), constPath);

    const out = await capture(async () => {
      await runSign(constPath, { privateKey: keyPath });
      await runVerifyConstitution(constPath, { publicKey: pubPath });
    });

    expect(out.errs).toEqual([]);
    expect(out.exitCode).toBe(0);
    expect(out.logs.join("\n")).toContain("Status:    VERIFIED");
  });
});
