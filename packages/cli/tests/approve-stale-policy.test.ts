/**
 * `sanna approve` must only ever write an approval for the exact
 * author-signed revision it was started for. A queued approver re-reads the
 * constitution under the sidecar lock and rechecks the trusted-author
 * revision immediately before writing; an author edit at either point aborts
 * cleanly and leaves both the constitution and the sidecar untouched.
 *
 * Interleavings are forced deterministically: either by holding the sidecar
 * lock while the approver is queued, or via a hook that runs right after the
 * approval is signed (i.e. after the under-lock read, before the write).
 * Nothing relies on timing for correctness.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import {
  mkdtempSync,
  rmSync,
  readFileSync,
  existsSync,
  writeFileSync,
  unlinkSync,
} from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

const hooks = vi.hoisted(() => ({ afterSign: null as null | (() => void) }));

vi.mock("@sanna-ai/core", async (importOriginal) => {
  const mod = await importOriginal<typeof import("@sanna-ai/core")>();
  return {
    ...mod,
    addConstitutionApproval: (...args: Parameters<typeof mod.addConstitutionApproval>) => {
      const out = mod.addConstitutionApproval(...args);
      const hook = hooks.afterSign;
      hooks.afterSign = null;
      hook?.();
      return out;
    },
  };
});

import {
  generateKeypair,
  exportPrivateKeyPem,
  exportPublicKeyPem,
  signConstitution,
  saveConstitution,
  loadConstitution,
  verifyConstitutionApproval,
} from "@sanna-ai/core";
import type { Constitution } from "@sanna-ai/core";
import { runApprove } from "../src/commands/approve.js";

function makeConstitution(): Constitution {
  return {
    schema_version: "1.0.0",
    identity: {
      agent_name: "stale-policy-agent",
      domain: "testing",
      description: "Approval staleness test agent",
      extensions: {},
    },
    provenance: {
      authored_by: "author@example.test",
      approved_by: ["author@example.test"],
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

describe("approve: queued approver vs. concurrent author edits", () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "sanna-approve-stale-"));
    hooks.afterSign = null;
  });

  afterEach(() => {
    hooks.afterSign = null;
    process.exitCode = 0;
    try { rmSync(tmpDir, { recursive: true, force: true }); } catch { /* */ }
  });

  function keyFiles(name: string) {
    const kp = generateKeypair();
    const keyPath = join(tmpDir, `${name}.key`);
    const pubPath = join(tmpDir, `${name}.pub`);
    writeFileSync(keyPath, exportPrivateKeyPem(kp.privateKey));
    writeFileSync(pubPath, exportPublicKeyPem(kp.publicKey));
    return { kp, keyPath, pubPath };
  }

  function fixture() {
    const author = keyFiles("author");
    const signers = ["a", "b", "c"].map((n) => keyFiles(`approver-${n}`));
    const constPath = join(tmpDir, "constitution.yaml");
    saveConstitution(signConstitution(makeConstitution(), author.kp.privateKey, "author@example.test"), constPath);
    const approvalFile = join(tmpDir, "constitution.approval.json");
    const lockPath = `${approvalFile}.lock`;
    const trusted = signers.map((s) => s.pubPath);
    const trustedKeys = signers.map((s) => s.kp.publicKey);
    return { author, signers, constPath, approvalFile, lockPath, trusted, trustedKeys };
  }

  /** Ordinary author edit: add a boundary and re-sign with the trusted author key. */
  function authorEdit(constPath: string, authorKey: ReturnType<typeof generateKeypair>["privateKey"]) {
    const c = loadConstitution(constPath);
    c.boundaries.push({ id: "B002", description: "New rule", category: "scope", severity: "low" });
    saveConstitution(signConstitution(c, authorKey, "author@example.test"), constPath);
  }

  /**
   * Run approvals with output captured once around the whole batch (so
   * concurrent runs do not interleave console patching). Each call starts
   * synchronously: by the time this returns, every run has loaded the
   * constitution it was invoked for and is queued on (or holding) the lock.
   */
  function startCaptured(runs: Array<() => Promise<void>>): Promise<{ exitCode: number; out: string }> {
    const lines: string[] = [];
    const origLog = console.log;
    const origErr = console.error;
    console.log = (...args: unknown[]) => lines.push(args.join(" "));
    console.error = (...args: unknown[]) => lines.push(args.join(" "));
    process.exitCode = 0;
    const started = runs.map((r) => r());
    return Promise.all(started).finally(() => {
      console.log = origLog;
      console.error = origErr;
    }).then(() => {
      const exitCode = Number(process.exitCode ?? 0);
      process.exitCode = 0;
      return { exitCode, out: lines.join("\n") };
    });
  }

  async function firstApproval(f: ReturnType<typeof fixture>, quorum: number) {
    const r = await startCaptured([() => runApprove(f.constPath, {
      privateKey: f.signers[0].keyPath,
      authorPublicKey: f.author.pubPath,
      approverPublicKey: f.trusted,
      requiredApprovals: String(quorum),
      approvalFile: f.approvalFile,
    })]);
    expect(r.exitCode, r.out).toBe(0);
  }

  function approveAs(f: ReturnType<typeof fixture>, i: number) {
    return () => runApprove(f.constPath, {
      privateKey: f.signers[i].keyPath,
      authorPublicKey: f.author.pubPath,
      approverPublicKey: f.trusted,
      approvalFile: f.approvalFile,
      lockTimeoutMs: 10_000,
    });
  }

  it("refuses when the author re-signs while the approver is queued, leaving both files intact", async () => {
    const f = fixture();
    await firstApproval(f, 2);
    const requested = loadConstitution(f.constPath);

    writeFileSync(f.lockPath, "held-by-test", { flag: "wx" });
    const pending = startCaptured([approveAs(f, 1)]);
    // B is queued on the lock having loaded the revision it was invoked for.
    authorEdit(f.constPath, f.author.kp.privateKey);
    const sidecarBefore = readFileSync(f.approvalFile, "utf-8");
    const constitutionBefore = readFileSync(f.constPath, "utf-8");
    expect(readFileSync(f.lockPath, "utf-8")).toBe("held-by-test");
    unlinkSync(f.lockPath);

    const r = await pending;
    expect(r.exitCode).toBe(1);
    expect(r.out).toMatch(/stale/i);
    expect(r.out).toMatch(/queued/i);
    expect(r.out).toMatch(/nothing was written/i);
    expect(readFileSync(f.approvalFile, "utf-8")).toBe(sidecarBefore);
    expect(readFileSync(f.constPath, "utf-8")).toBe(constitutionBefore);
    expect(existsSync(f.lockPath)).toBe(false);

    // The committed sidecar still holds only A's approval for the old revision.
    const env = JSON.parse(sidecarBefore);
    expect(env.approvals.map((x: { approver_key_id: string }) => x.approver_key_id))
      .toEqual([f.signers[0].kp.keyId]);
    expect(verifyConstitutionApproval(env, requested, f.author.kp.publicKey, f.trustedKeys).state)
      .toBe("pending");
  });

  it("does not create a request for the old revision when the author re-signs while queued", async () => {
    const f = fixture();
    writeFileSync(f.lockPath, "held-by-test", { flag: "wx" });
    const pending = startCaptured([approveAs(f, 0)]);
    authorEdit(f.constPath, f.author.kp.privateKey);
    const constitutionBefore = readFileSync(f.constPath, "utf-8");
    unlinkSync(f.lockPath);

    const r = await pending;
    expect(r.exitCode).toBe(1);
    expect(r.out).toMatch(/stale/i);
    expect(existsSync(f.approvalFile)).toBe(false);
    expect(readFileSync(f.constPath, "utf-8")).toBe(constitutionBefore);
    expect(existsSync(f.lockPath)).toBe(false);
  });

  it("refuses when the constitution is replaced by one the trusted author did not sign while queued", async () => {
    const f = fixture();
    await firstApproval(f, 2);
    const impostor = generateKeypair();

    writeFileSync(f.lockPath, "held-by-test", { flag: "wx" });
    const pending = startCaptured([approveAs(f, 1)]);
    saveConstitution(signConstitution(makeConstitution(), impostor.privateKey, "author@example.test"), f.constPath);
    const sidecarBefore = readFileSync(f.approvalFile, "utf-8");
    const constitutionBefore = readFileSync(f.constPath, "utf-8");
    unlinkSync(f.lockPath);

    const r = await pending;
    expect(r.exitCode).toBe(1);
    expect(r.out).toMatch(/stale/i);
    expect(readFileSync(f.approvalFile, "utf-8")).toBe(sidecarBefore);
    expect(readFileSync(f.constPath, "utf-8")).toBe(constitutionBefore);
  });

  it.each([
    ["an existing request", true],
    ["a new request", false],
  ])("aborts the write when the author re-signs after the under-lock read (%s)", async (_label, existing) => {
    const f = fixture();
    if (existing) await firstApproval(f, 2);
    const sidecarBefore = existing ? readFileSync(f.approvalFile, "utf-8") : null;
    let constitutionAfterEdit: string | null = null;

    // Runs after the approval was signed over the revision read under the
    // lock, before the sidecar write.
    hooks.afterSign = () => {
      authorEdit(f.constPath, f.author.kp.privateKey);
      constitutionAfterEdit = readFileSync(f.constPath, "utf-8");
    };
    const r = await startCaptured([approveAs(f, existing ? 1 : 0)]);

    expect(constitutionAfterEdit).not.toBeNull();
    expect(r.exitCode).toBe(1);
    expect(r.out).toMatch(/stale/i);
    expect(r.out).toMatch(/being signed/i);
    expect(r.out).toMatch(/nothing was written/i);
    if (sidecarBefore === null) {
      expect(existsSync(f.approvalFile)).toBe(false);
    } else {
      expect(readFileSync(f.approvalFile, "utf-8")).toBe(sidecarBefore);
    }
    expect(readFileSync(f.constPath, "utf-8")).toBe(constitutionAfterEdit);
    expect(existsSync(f.lockPath)).toBe(false);
  });

  it("proceeds when the constitution is rewritten with the same signed revision", async () => {
    const f = fixture();
    await firstApproval(f, 2);
    hooks.afterSign = () => {
      // Same author-signed content re-saved: the exact revision is unchanged.
      saveConstitution(loadConstitution(f.constPath), f.constPath);
    };
    const r = await startCaptured([approveAs(f, 1)]);
    expect(r.exitCode, r.out).toBe(0);
    const env = JSON.parse(readFileSync(f.approvalFile, "utf-8"));
    expect(env.approvals.length).toBe(2);
    expect(verifyConstitutionApproval(
      env, loadConstitution(f.constPath), f.author.kp.publicKey, f.trustedKeys,
    ).accepted).toBe(true);
  });

  it("unchanged policy: concurrently queued approvers all commit", async () => {
    const f = fixture();
    await firstApproval(f, 3);
    const constitutionBefore = readFileSync(f.constPath, "utf-8");

    writeFileSync(f.lockPath, "held-by-test", { flag: "wx" });
    const pending = startCaptured([approveAs(f, 1), approveAs(f, 2)]);
    unlinkSync(f.lockPath);

    const r = await pending;
    expect(r.exitCode, r.out).toBe(0);
    const env = JSON.parse(readFileSync(f.approvalFile, "utf-8"));
    expect(new Set(env.approvals.map((x: { approver_key_id: string }) => x.approver_key_id)))
      .toEqual(new Set(f.signers.map((s) => s.kp.keyId)));
    const v = verifyConstitutionApproval(
      env, loadConstitution(f.constPath), f.author.kp.publicKey, f.trustedKeys,
    );
    expect(v.accepted).toBe(true);
    expect(env.status).toBe("approved");
    expect(readFileSync(f.constPath, "utf-8")).toBe(constitutionBefore);
    expect(existsSync(f.lockPath)).toBe(false);
  });
});
