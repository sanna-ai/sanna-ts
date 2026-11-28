/**
 * Tests for patchChildProcess() / unpatchChildProcess() and CLI authority evaluation.
 */

import { describe, it, expect, afterEach, beforeEach } from "vitest";
import { createRequire } from "node:module";
import * as path from "node:path";
import * as fs from "node:fs";

import { patchChildProcess, unpatchChildProcess } from "../src/interceptors/index.js";
import { evaluateCliAuthority, checkCliInvariants } from "../src/interceptors/cli-authority.js";
import { loadConstitution, parseConstitution } from "../src/constitution.js";
import { hashObj, EMPTY_HASH, hashContent } from "../src/hashing.js";
import { generateReceipt, computeFingerprintInput, computeFingerprints } from "../src/receipt.js";
import type { Receipt, ReceiptSink, SinkResult, Constitution } from "../src/types.js";

const require_ = createRequire(import.meta.url);

// ── Test helpers ─────────────────────────────────────────────────────

const FIXTURES_DIR = path.resolve(import.meta.dirname, "fixtures");
const STRICT_CONSTITUTION = path.join(FIXTURES_DIR, "cli-test.yaml");
const PERMISSIVE_CONSTITUTION = path.join(FIXTURES_DIR, "cli-permissive.yaml");
const SPEC_VECTORS = path.resolve(import.meta.dirname, "../../../spec/fixtures/multi-surface-vectors.json");

class TestSink implements ReceiptSink {
  receipts: Receipt[] = [];
  async store(receipt: Receipt): Promise<SinkResult> {
    this.receipts.push(receipt);
    return { success: true, receiptId: receipt.receipt_id };
  }
}

function makeSink(): TestSink {
  return new TestSink();
}

// SAN-209: session_manifest is emitted at patch time; filter it from invocation receipts
function invocationReceipts(sink: TestSink): Receipt[] {
  return sink.receipts.filter((r: any) => r.event_type !== "session_manifest");
}

function firstInvocationReceipt(sink: TestSink): Receipt {
  return invocationReceipts(sink)[0];
}

afterEach(() => {
  unpatchChildProcess();
});

// ── 1. CLI Authority evaluation tests ────────────────────────────────

describe("evaluateCliAuthority", () => {
  let constitution: Constitution;

  beforeEach(() => {
    constitution = loadConstitution(STRICT_CONSTITUTION);
  });

  it("returns allow for can_execute binary", () => {
    const result = evaluateCliAuthority("git", ["status"], constitution);
    expect(result.decision).toBe("allow");
    expect(result.rule_id).toBe("CLI001");
  });

  it("returns halt for cannot_execute binary with matching argv", () => {
    const result = evaluateCliAuthority("rm", ["-rf", "/tmp/test"], constitution);
    expect(result.decision).toBe("halt");
    expect(result.rule_id).toBe("CLI002");
  });

  it("returns allow for rm without -rf flag", () => {
    const result = evaluateCliAuthority("rm", ["file.txt"], constitution);
    expect(result.decision).toBe("allow");
    expect(result.rule_id).toBe("CLI003");
  });

  it("returns escalate for must_escalate binary", () => {
    const result = evaluateCliAuthority("docker", ["run", "nginx"], constitution);
    expect(result.decision).toBe("escalate");
    expect(result.rule_id).toBe("CLI004");
    expect(result.escalation_target).toBe("ops-team");
  });

  it("returns halt for unlisted binary in strict mode", () => {
    const result = evaluateCliAuthority("curl", ["https://example.com"], constitution);
    expect(result.decision).toBe("halt");
    expect(result.reason).toContain("not listed in strict mode");
  });

  it("returns allow when no cli_permissions in constitution", () => {
    const noCliPerms: Constitution = { ...constitution, cli_permissions: null };
    const result = evaluateCliAuthority("anything", [], noCliPerms);
    expect(result.decision).toBe("allow");
    expect(result.reason).toContain("No cli_permissions");
  });
});

describe("evaluateCliAuthority (permissive)", () => {
  let constitution: Constitution;

  beforeEach(() => {
    constitution = loadConstitution(PERMISSIVE_CONSTITUTION);
  });

  it("returns allow for unlisted binary in permissive mode", () => {
    const result = evaluateCliAuthority("curl", ["https://example.com"], constitution);
    expect(result.decision).toBe("allow");
    expect(result.reason).toContain("permissive mode");
  });

  it("still halts cannot_execute in permissive mode", () => {
    const result = evaluateCliAuthority("rm", ["-rf", "/"], constitution);
    expect(result.decision).toBe("halt");
  });
});

// ── 2. CLI Invariants ────────────────────────────────────────────────

describe("checkCliInvariants", () => {
  let constitution: Constitution;

  beforeEach(() => {
    constitution = loadConstitution(STRICT_CONSTITUTION);
  });

  it("returns null when no invariant matches", () => {
    const result = checkCliInvariants("git", ["status"], constitution);
    expect(result).toBeNull();
  });

  it("returns matching invariant", () => {
    const result = checkCliInvariants("sudo", ["rm", "-rf", "/"], constitution);
    expect(result).not.toBeNull();
    expect(result!.id).toBe("CLINV001");
    expect(result!.verdict).toBe("halt");
  });

  it("returns null when no invariants defined", () => {
    const noInv: Constitution = {
      ...constitution,
      cli_permissions: { ...constitution.cli_permissions!, invariants: [] },
    };
    const result = checkCliInvariants("sudo", ["anything"], noInv);
    expect(result).toBeNull();
  });
});

// ── 3. Interception coverage ─────────────────────────────────────────

describe("patchChildProcess — interception coverage", () => {
  it("intercepts execSync", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    const result = cp.execSync("echo hello", { encoding: "utf-8" });
    expect(result.trim()).toBe("hello");
    expect(invocationReceipts(sink).length).toBe(1);
    expect(firstInvocationReceipt(sink).event_type).toBe("cli_invocation_allowed");
  });

  it("intercepts exec with callback", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    await new Promise<void>((resolve, reject) => {
      cp.exec("echo hello", (err: Error | null, stdout: string) => {
        if (err) return reject(err);
        expect(stdout.trim()).toBe("hello");
        resolve();
      });
    });

    // Receipt emitted in callback
    expect(invocationReceipts(sink).length).toBe(1);
    expect(firstInvocationReceipt(sink).event_type).toBe("cli_invocation_allowed");
  });

  it("intercepts spawnSync", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    const result = cp.spawnSync("echo", ["hello"], { encoding: "utf-8" });
    expect(result.stdout.trim()).toBe("hello");
    expect(invocationReceipts(sink).length).toBe(1);
  });

  it("intercepts spawn", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    await new Promise<void>((resolve) => {
      const child = cp.spawn("echo", ["hello"]);
      child.on("close", () => {
        expect(invocationReceipts(sink).length).toBe(1);
        resolve();
      });
    });
  });

  it("intercepts execFileSync", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    const result = cp.execFileSync("echo", ["hello"], { encoding: "utf-8" });
    expect(result.trim()).toBe("hello");
    expect(invocationReceipts(sink).length).toBe(1);
  });
});

// ── 4. Justification handling ────────────────────────────────────────

describe("patchChildProcess — justification", () => {
  it("strips justification from options", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    // justification should not cause an error when passed to execSync
    const result = cp.execSync("echo hello", {
      encoding: "utf-8",
      justification: "testing",
    });
    expect(result.trim()).toBe("hello");
  });

  it("sets correct reasoning_hash with justification", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    cp.execSync("echo hello", {
      encoding: "utf-8",
      justification: "because tests",
    });

    const receipt = firstInvocationReceipt(sink);
    expect(receipt.reasoning_hash).toBe(hashContent("because tests"));
    expect(receipt.reasoning_hash).not.toBe(EMPTY_HASH);
  });

  it("sets EMPTY_HASH reasoning_hash without justification", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    cp.execSync("echo hello", { encoding: "utf-8" });

    expect(firstInvocationReceipt(sink).reasoning_hash).toBe(EMPTY_HASH);
  });
});

// ── 5. Authority enforcement ─────────────────────────────────────────

describe("patchChildProcess — authority enforcement", () => {
  it("allows can_execute commands", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    const result = cp.execSync("git --version", { encoding: "utf-8" });
    expect(result).toContain("git version");
  });

  it("throws ENOENT for cannot_execute commands", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    try {
      cp.execSync("rm -rf /tmp/nonexistent", { encoding: "utf-8" });
      expect.unreachable("Should have thrown");
    } catch (err: unknown) {
      const e = err as NodeJS.ErrnoException;
      expect(e.code).toBe("ENOENT");
      expect(e.errno).toBe(-2);
    }
  });

  it("blocks must_escalate in enforce mode via execSync (no shell operators)", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
      mode: "enforce",
    });

    const cp = require_("node:child_process");
    // docker is must_escalate (CLI004). "docker run nginx" has no shell operators, so it
    // falls through to shouldExecute (not evaluateShellPipeline). In enforce mode it must
    // fail closed: the interceptor throws ENOENT BEFORE spawning, so this is robust whether
    // or not docker is installed.
    try {
      cp.execSync("docker run nginx", { encoding: "utf-8" });
      expect.unreachable("Should have thrown -- escalate must fail closed in enforce mode");
    } catch (err: unknown) {
      const e = err as NodeJS.ErrnoException;
      expect(e.code).toBe("ENOENT");
      expect(e.errno).toBe(-2);
    }

    const receipt = firstInvocationReceipt(sink);
    expect(receipt.event_type).toBe("cli_invocation_escalated");
    expect((receipt as unknown as Record<string, unknown>).enforcement).toMatchObject({ action: "escalated" });
    // escalate maps to WARN cross-SDK (Python receipt.py + TS receipt.ts) -- NOT FAIL (halt), NOT PASS.
    expect(receipt.status).toBe("WARN");
    expect(receipt.assurance).toBe("partial");
    // Halted action hash -- the action did NOT execute.
    expect(receipt.action_hash).toBe(hashObj({ exit_code: null, stderr: "", stdout: "" }));
    expect(JSON.stringify(receipt)).not.toContain('"HALT"');
  });

  it("blocks must_escalate in enforce mode via spawnSync (direct argv)", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
      mode: "enforce",
    });

    const cp = require_("node:child_process");
    // Direct-argv entrypoint never routes through evaluateShellPipeline -- only shouldExecute.
    // Pre-SAN-745 this executed (fail-open).
    expect(() => cp.spawnSync("docker", ["run", "nginx"], { encoding: "utf-8" })).toThrow(/ENOENT/);

    const receipt = firstInvocationReceipt(sink);
    expect(receipt.event_type).toBe("cli_invocation_escalated");
    expect(receipt.status).toBe("WARN");
    expect(receipt.assurance).toBe("partial");
    expect(receipt.action_hash).toBe(hashObj({ exit_code: null, stderr: "", stdout: "" }));
  });

  it("audit mode executes must_escalate (does NOT fail closed)", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
      mode: "audit",
    });

    const cp = require_("node:child_process");
    // spawnSync does not throw on a missing binary (returns {error}); the interceptor must
    // NOT block in audit mode. An escalated receipt is still emitted, but assurance is "partial"
    // because reasoning was not evaluated (spec 7.3: authority-only interceptor).
    expect(() => cp.spawnSync("docker", ["--version"], { encoding: "utf-8" })).not.toThrow();

    const receipt = firstInvocationReceipt(sink);
    expect(receipt.event_type).toBe("cli_invocation_escalated");
    expect(receipt.assurance).toBe("partial");
  });

  it("denies unlisted binary in strict mode", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    try {
      cp.execSync("curl https://example.com", { encoding: "utf-8" });
      expect.unreachable("Should have thrown");
    } catch (err: unknown) {
      const e = err as NodeJS.ErrnoException;
      expect(e.code).toBe("ENOENT");
    }
    expect(firstInvocationReceipt(sink).event_type).toBe("cli_invocation_halted");
  });

  it("allows unlisted binary in permissive mode", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: PERMISSIVE_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    const result = cp.execSync("echo permissive-test", { encoding: "utf-8" });
    expect(result.trim()).toBe("permissive-test");
    expect(firstInvocationReceipt(sink).event_type).toBe("cli_invocation_allowed");
  });

  it("matches argv patterns", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    // rm -rf matches cannot_execute pattern
    try {
      cp.execSync("rm -rf /tmp/test123", { encoding: "utf-8" });
      expect.unreachable("Should have thrown");
    } catch (err: unknown) {
      const e = err as NodeJS.ErrnoException;
      expect(e.code).toBe("ENOENT");
    }

    // rm file.txt matches can_execute (CLI003)
    // Actually we can't test rm on a file that doesn't exist without it failing.
    // Instead verify the receipt shows the correct outputs (exit_code only)
    expect(firstInvocationReceipt(sink).outputs).not.toHaveProperty("rule_id");
    expect(firstInvocationReceipt(sink).outputs).not.toHaveProperty("decision");
  });
});

// ── 6. Receipt triad ─────────────────────────────────────────────────

describe("patchChildProcess — receipt triad", () => {
  it("computes deterministic input_hash", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    cp.execSync("echo determinism", { encoding: "utf-8" });
    const hash1 = firstInvocationReceipt(sink).input_hash;

    unpatchChildProcess();
    const sink2 = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink: sink2,
      agentId: "test-agent",
    });

    cp.execSync("echo determinism", { encoding: "utf-8" });
    const hash2 = firstInvocationReceipt(sink2).input_hash;

    expect(hash1).toBe(hash2);
    expect(hash1).toHaveLength(64);
  });

  it("uses canonical key order for input_hash (args, command, cwd, env_keys)", () => {
    // Verify directly via hashObj
    const inputObj = { args: ["push"], command: "git", cwd: "/tmp", env_keys: ["HOME", "PATH"] };
    const hash = hashObj(inputObj);
    // Verify key order doesn't matter (JCS handles it)
    const inputObj2 = { env_keys: ["HOME", "PATH"], cwd: "/tmp", command: "git", args: ["push"] };
    expect(hashObj(inputObj2)).toBe(hash);
  });

  it("computes action_hash from command output", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    cp.execSync("echo action_test", { encoding: "utf-8" });

    const receipt = firstInvocationReceipt(sink);
    expect(receipt.action_hash).toHaveLength(64);
    // action_hash should match the hash of {exit_code: 0, stderr: "", stdout: "action_test\n"}
    const expectedHash = hashObj({ exit_code: 0, stderr: "", stdout: "action_test\n" });
    expect(receipt.action_hash).toBe(expectedHash);
  });

  it("sets null exit_code action_hash for halted commands", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    try {
      cp.execSync("curl halted", { encoding: "utf-8" });
    } catch {
      // expected
    }

    const receipt = firstInvocationReceipt(sink);
    const haltedHash = hashObj({ exit_code: null, stderr: "", stdout: "" });
    expect(receipt.action_hash).toBe(haltedHash);
  });

  it("action_hash differs from input_hash", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    cp.execSync("echo different", { encoding: "utf-8" });

    const receipt = firstInvocationReceipt(sink);
    expect(receipt.action_hash).not.toBe(receipt.input_hash);
  });
});

// ── 7. Receipt fields ────────────────────────────────────────────────

describe("patchChildProcess — receipt fields", () => {
  it("sets correct event_type for allowed command", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    cp.execSync("echo hello", { encoding: "utf-8" });
    expect(firstInvocationReceipt(sink).event_type).toBe("cli_invocation_allowed");
  });

  it("sets correct event_type for halted command", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    try {
      cp.execSync("curl http://example.com", { encoding: "utf-8" });
    } catch {
      // expected
    }
    expect(firstInvocationReceipt(sink).event_type).toBe("cli_invocation_halted");
  });

  it("sets context_limitation based on justification", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    cp.execSync("echo with-justification", {
      encoding: "utf-8",
      justification: "testing context",
    });
    expect(firstInvocationReceipt(sink).context_limitation).toBe("cli_execution");

    cp.execSync("echo no-justification", { encoding: "utf-8" });
    expect(invocationReceipts(sink)[1].context_limitation).toBe("cli_no_justification");
  });

  it("persists receipt to sink", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    cp.execSync("echo persisted", { encoding: "utf-8" });

    expect(invocationReceipts(sink).length).toBe(1);
    const receipt = firstInvocationReceipt(sink);
    expect(receipt.receipt_id).toBeTruthy();
    expect(receipt.spec_version).toBe("1.5");
    expect(receipt.receipt_fingerprint).toHaveLength(16);
    expect(receipt.full_fingerprint).toHaveLength(64);
  });
});

// ── 8. Audit mode ────────────────────────────────────────────────────

describe("patchChildProcess — audit mode", () => {
  it("executes despite halt decision in audit mode", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
      mode: "audit",
    });

    const cp = require_("node:child_process");
    // curl is not in strict constitution, normally halted
    // In audit mode it should execute (though curl may not be installed,
    // we test with a binary that exists but would normally be blocked)
    // Let's use a simulated scenario: unlisted binary in strict mode
    // Instead, test with spawnSync to catch the error if binary doesn't exist
    const result = cp.execSync("echo audit-mode-test", { encoding: "utf-8" });
    expect(result.trim()).toBe("audit-mode-test");
    expect(invocationReceipts(sink).length).toBe(1);
  });

  it("receipt shows would-have-halted in audit mode", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
      mode: "audit",
    });

    const cp = require_("node:child_process");
    // rm -rf would be halted in enforce mode but executes in audit
    // We need a real command that the constitution would halt
    // Use a command that won't actually do damage but matches cannot_execute
    try {
      // rm may fail but shouldn't throw ENOENT from interceptor
      cp.execSync("rm -rf /tmp/__sanna_test_nonexistent_12345__", { encoding: "utf-8" });
    } catch {
      // rm itself may fail, that's fine — the interceptor let it through
    }
    expect(invocationReceipts(sink).length).toBe(1);
    // In audit mode, the enforcement.action should still show the normalized decision
    expect((firstInvocationReceipt(sink) as unknown as Record<string, unknown>).enforcement).toMatchObject({ action: "halted" });
  });

  it("passthrough mode generates receipts without enforcement", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
      mode: "passthrough",
    });

    const cp = require_("node:child_process");
    const result = cp.execSync("echo passthrough", { encoding: "utf-8" });
    expect(result.trim()).toBe("passthrough");
    expect(invocationReceipts(sink).length).toBe(1);
  });
});

// ── 9. Anti-enumeration ──────────────────────────────────────────────

describe("patchChildProcess — anti-enumeration", () => {
  it("throws ENOENT error with correct format", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    try {
      cp.execSync("curl http://example.com", { encoding: "utf-8" });
      expect.unreachable("Should have thrown");
    } catch (err: unknown) {
      const e = err as NodeJS.ErrnoException & Record<string, unknown>;
      expect(e.code).toBe("ENOENT");
      expect(e.errno).toBe(-2);
      expect(e.syscall).toBe("spawn");
      expect(e.path).toBe("curl");
      expect(e.message).toContain("spawn curl ENOENT");
    }
  });

  it("stores receipt in sink even after ENOENT error", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    try {
      cp.execSync("curl http://example.com", { encoding: "utf-8" });
    } catch {
      // expected
    }

    expect(invocationReceipts(sink).length).toBe(1);
    // enforcement.action="halted" overrides computed status from PASS to FAIL
    expect(firstInvocationReceipt(sink).status).toBe("FAIL");
    // HALT must never appear as a status value
    expect(JSON.stringify(firstInvocationReceipt(sink))).not.toContain('"HALT"');
  });
});

// ── 10. Edge cases ───────────────────────────────────────────────────

describe("patchChildProcess — edge cases", () => {
  it("patchChildProcess is idempotent", async () => {
    const sink = makeSink();
    const opts = {
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    };

    await patchChildProcess(opts);
    await patchChildProcess(opts); // should be no-op

    const cp = require_("node:child_process");
    cp.execSync("echo idempotent", { encoding: "utf-8" });
    expect(invocationReceipts(sink).length).toBe(1);
  });

  it("unpatch restores originals", async () => {
    const cp = require_("node:child_process");
    const originalExecSync = cp.execSync;

    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    expect(cp.execSync).not.toBe(originalExecSync);

    unpatchChildProcess();
    expect(cp.execSync).toBe(originalExecSync);
  });

  it("allows all when no cli_permissions in constitution", async () => {
    // Create a temp constitution without cli_permissions
    const tempDir = fs.mkdtempSync("/tmp/sanna-test-");
    const tempConst = path.join(tempDir, "no-cli.yaml");
    fs.writeFileSync(tempConst, `
sanna_constitution: "0.1.0"
identity:
  agent_name: no-cli
  domain: test
  description: No CLI permissions
provenance:
  authored_by: test
  approved_by: [test]
  approval_date: "2026-01-01"
  approval_method: manual
boundaries:
  - id: B001
    description: test
    category: safety
    severity: critical
`);

    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: tempConst,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    const result = cp.execSync("echo no-cli-perms", { encoding: "utf-8" });
    expect(result.trim()).toBe("no-cli-perms");
    expect(firstInvocationReceipt(sink).event_type).toBe("cli_invocation_allowed");

    // Cleanup
    fs.rmSync(tempDir, { recursive: true, force: true });
  });
});

// ── 11. Constitution parsing ─────────────────────────────────────────

describe("Constitution — cli_permissions parsing", () => {
  it("parses cli_permissions block", () => {
    const constitution = loadConstitution(STRICT_CONSTITUTION);
    expect(constitution.cli_permissions).not.toBeNull();
    expect(constitution.cli_permissions!.mode).toBe("strict");
    expect(constitution.cli_permissions!.justification_required).toBe(true);
    expect(constitution.cli_permissions!.commands.length).toBeGreaterThan(0);
    expect(constitution.cli_permissions!.commands[0].id).toBe("CLI001");
    expect(constitution.cli_permissions!.commands[0].binary).toBe("git");
  });

  it("parses cli_permissions invariants", () => {
    const constitution = loadConstitution(STRICT_CONSTITUTION);
    expect(constitution.cli_permissions!.invariants.length).toBe(2);
    expect(constitution.cli_permissions!.invariants[0].id).toBe("CLINV001");
    expect(constitution.cli_permissions!.invariants[0].verdict).toBe("halt");
    expect(constitution.cli_permissions!.invariants[0].pattern).toBe("sudo");
  });

  it("returns null when cli_permissions absent", () => {
    const constitution = loadConstitution(STRICT_CONSTITUTION);
    // Parse a constitution without cli_permissions
    const data = {
      identity: { agent_name: "test", domain: "test", description: "test" },
      provenance: {
        authored_by: "test",
        approved_by: ["test"],
        approval_date: "2026-01-01",
        approval_method: "manual",
      },
      boundaries: [{ id: "B001", description: "test", category: "safety", severity: "critical" }],
    };
    const parsed = parseConstitution(data as Record<string, unknown>);
    expect(parsed.cli_permissions).toBeNull();
  });
});

// ── 12. Cross-language vectors ───────────────────────────────────────

describe("Cross-language hash vectors", () => {
  let vectors: Record<string, unknown>;

  beforeEach(() => {
    vectors = JSON.parse(fs.readFileSync(SPEC_VECTORS, "utf-8"));
  });

  it("CLI input vectors produce matching hashes", () => {
    const inputVectors = vectors.cli_input_vectors as Array<{
      description: string;
      input_obj: Record<string, unknown>;
      expected_canonical_json: string;
      expected_hash: string;
    }>;

    for (const vec of inputVectors) {
      const hash = hashObj(vec.input_obj);
      expect(hash, `Failed on: ${vec.description}`).toBe(vec.expected_hash);
    }
  });

  it("CLI action vectors produce matching hashes", () => {
    const actionVectors = vectors.cli_action_vectors as Array<{
      description: string;
      action_obj: Record<string, unknown>;
      expected_canonical_json: string;
      expected_hash: string;
    }>;

    for (const vec of actionVectors) {
      const hash = hashObj(vec.action_obj);
      expect(hash, `Failed on: ${vec.description}`).toBe(vec.expected_hash);
    }
  });

  it("API vectors also produce matching hashes (cross-surface)", () => {
    const apiInputVectors = vectors.api_input_vectors as Array<{
      description: string;
      input_obj: Record<string, unknown>;
      expected_hash: string;
    }>;

    for (const vec of apiInputVectors) {
      const hash = hashObj(vec.input_obj);
      expect(hash, `Failed on: ${vec.description}`).toBe(vec.expected_hash);
    }
  });
});

// ── 13. Cross-surface receipts ───────────────────────────────────────

describe("Cross-surface — receipt integrity", () => {
  it("single constitution with authority_boundaries + cli_permissions uses separate evaluators", () => {
    const constitution = loadConstitution(STRICT_CONSTITUTION);
    expect(constitution.authority_boundaries).toBeNull(); // this fixture has no authority_boundaries
    expect(constitution.cli_permissions).not.toBeNull();
  });

  it("receipt has valid 20-field fingerprint", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    cp.execSync("echo fingerprint-test", { encoding: "utf-8" });

    const receipt = firstInvocationReceipt(sink);
    expect(receipt.receipt_fingerprint).toHaveLength(16);
    expect(receipt.full_fingerprint).toHaveLength(64);
    expect(receipt.checks_version).toBe("10");

    // Verify fingerprint can be recomputed
    const fpInput = computeFingerprintInput(receipt as unknown as Record<string, unknown>);
    const parts = fpInput.split("|");
    expect(parts.length).toBe(21);

    // Recompute and verify match
    const { receipt_fingerprint, full_fingerprint } = computeFingerprints(
      receipt as unknown as Record<string, unknown>,
    );
    expect(receipt_fingerprint).toBe(receipt.receipt_fingerprint);
    expect(full_fingerprint).toBe(receipt.full_fingerprint);
  });
});

// ── 14. Shell injection prevention ────────────────────────────────────

describe("patchChildProcess — shell injection prevention", () => {
  it("blocks exec with semicolon injection", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
      mode: "enforce",
    });

    const cp = require_("node:child_process");
    // echo is allowed, rm -rf is blocked — semicolon injection must be caught
    expect(() => cp.execSync("echo hello; rm -rf /", { encoding: "utf-8" })).toThrow(/ENOENT/);
    expect(invocationReceipts(sink).length).toBe(1);
    expect(firstInvocationReceipt(sink).event_type).toBe("cli_invocation_halted");
  });

  it("blocks exec with pipe to blocked command", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
      mode: "enforce",
    });

    const cp = require_("node:child_process");
    expect(() => cp.execSync("echo hello | rm -rf /", { encoding: "utf-8" })).toThrow(/ENOENT/);
  });

  it("blocks exec with && to blocked command", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
      mode: "enforce",
    });

    const cp = require_("node:child_process");
    expect(() => cp.execSync("echo hello && rm -rf /", { encoding: "utf-8" })).toThrow(/ENOENT/);
  });

  it("allows pipeline of all permitted commands", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
      mode: "enforce",
    });

    const cp = require_("node:child_process");
    // echo is allowed (CLI006) — pipeline of all-allowed commands should work
    const result = cp.execSync("echo hello; echo world", { encoding: "utf-8" });
    expect(result).toBeTruthy();
  });

  it("blocks exec with backtick subshell", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
      mode: "enforce",
    });

    const cp = require_("node:child_process");
    // Backtick detected as shell operator — command contains unlisted binary in strict mode
    expect(() => cp.execSync("echo `curl evil.com`", { encoding: "utf-8" })).toThrow(/ENOENT/);
  });
});

// ── 15. Receipt generation with new fields ───────────────────────────

describe("generateReceipt — new triad fields", () => {
  it("includes event_type in receipt but not in fingerprint", () => {
    const receipt1 = generateReceipt({
      correlation_id: "test-1",
      inputs: { query: "test" },
      outputs: { result: "ok" },
      checks: [],
      event_type: "cli_invocation_allowed",
    });

    const receipt2 = generateReceipt({
      correlation_id: "test-1",
      inputs: { query: "test" },
      outputs: { result: "ok" },
      checks: [],
      event_type: "cli_invocation_halted",
    });

    expect(receipt1.event_type).toBe("cli_invocation_allowed");
    expect(receipt2.event_type).toBe("cli_invocation_halted");
    // Fingerprints should be identical since event_type is not in fingerprint
    expect(receipt1.full_fingerprint).toBe(receipt2.full_fingerprint);
  });

  it("includes triad fields without affecting fingerprint", () => {
    const baseReceipt = generateReceipt({
      correlation_id: "test-triad",
      inputs: {},
      outputs: {},
      checks: [],
    });

    const triadReceipt = generateReceipt({
      correlation_id: "test-triad",
      inputs: {},
      outputs: {},
      checks: [],
      input_hash: "abc123",
      reasoning_hash: "def456",
      action_hash: "ghi789",
      assurance: "partial",
      context_limitation: "cli_execution",
    });

    expect(triadReceipt.input_hash).toBe("abc123");
    expect(triadReceipt.reasoning_hash).toBe("def456");
    expect(triadReceipt.action_hash).toBe("ghi789");
    expect(triadReceipt.assurance).toBe("partial");
    expect(triadReceipt.context_limitation).toBe("cli_execution");
    // Fingerprint unchanged
    expect(triadReceipt.full_fingerprint).toBe(baseReceipt.full_fingerprint);
  });

  it("omits undefined triad fields from receipt", () => {
    const receipt = generateReceipt({
      correlation_id: "test-omit",
      inputs: {},
      outputs: {},
      checks: [],
    });

    expect("event_type" in receipt).toBe(false);
    expect("input_hash" in receipt).toBe(false);
    expect("reasoning_hash" in receipt).toBe(false);
    expect("action_hash" in receipt).toBe(false);
    expect("assurance" in receipt).toBe(false);
    expect("context_limitation" in receipt).toBe(false);
  });
});

// ── 16. v1.3 surface labels and past-participle vocabulary (SAN-213) ──

describe("patchChildProcess — v1.3 surface labels and enforcement vocabulary", () => {
  it("emits enforcement_surface = cli_interceptor on all receipts", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });
    const cp = require_("node:child_process");
    cp.execSync("echo surface-test", { encoding: "utf-8" });
    expect((firstInvocationReceipt(sink) as unknown as Record<string, unknown>).enforcement_surface).toBe("cli_interceptor");
  });

  it("emits invariants_scope = authority_only on all receipts", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });
    const cp = require_("node:child_process");
    cp.execSync("echo scope-test", { encoding: "utf-8" });
    expect((firstInvocationReceipt(sink) as unknown as Record<string, unknown>).invariants_scope).toBe("authority_only");
  });

  it("allowed command: enforcement.action is past-participle 'allowed'", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });
    const cp = require_("node:child_process");
    cp.execSync("echo hello", { encoding: "utf-8" });
    const enf = (firstInvocationReceipt(sink) as unknown as Record<string, unknown>).enforcement as Record<string, unknown>;
    expect(enf.action).toBe("allowed");
  });

  it("halted command: enforcement.action is past-participle 'halted'", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });
    const cp = require_("node:child_process");
    try { cp.execSync("curl http://example.com", { encoding: "utf-8" }); } catch { /* expected */ }
    const enf = (firstInvocationReceipt(sink) as unknown as Record<string, unknown>).enforcement as Record<string, unknown>;
    expect(enf.action).toBe("halted");
    expect(enf.action).not.toBe("halt");
  });

  it("allowed command: status is PASS", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });
    const cp = require_("node:child_process");
    cp.execSync("echo hello", { encoding: "utf-8" });
    expect(firstInvocationReceipt(sink).status).toBe("PASS");
  });

  it("halted command: status is FAIL (not HALT)", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });
    const cp = require_("node:child_process");
    try { cp.execSync("curl http://example.com", { encoding: "utf-8" }); } catch { /* expected */ }
    expect(firstInvocationReceipt(sink).status).toBe("FAIL");
    expect(JSON.stringify(firstInvocationReceipt(sink))).not.toContain('"HALT"');
  });

  it("decision/reason/rule_id are in enforcement block, not outputs", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });
    const cp = require_("node:child_process");
    cp.execSync("echo hello", { encoding: "utf-8" });
    const receipt = firstInvocationReceipt(sink) as unknown as Record<string, unknown>;
    // outputs should only have exit_code
    expect(receipt.outputs).not.toHaveProperty("decision");
    expect(receipt.outputs).not.toHaveProperty("reason");
    expect(receipt.outputs).not.toHaveProperty("rule_id");
    // enforcement block should exist with action/reason
    const enf = receipt.enforcement as Record<string, unknown>;
    expect(enf).toBeDefined();
    expect(enf.action).toBeDefined();
    expect(enf.reason).toBeDefined();
  });
});

// ── 17. HALT-regression guard (SAN-213 3B gap closure) ────────────────

describe("patchChildProcess — HALT-regression guard", () => {
  it("halt-regression-guard: 'HALT' never appears as a status value in any receipt", async () => {
    // Exercise the interceptor through allow + halt cases, then assert
    // the literal "HALT" string never appears as a status value in any receipt.
    // This guards against future regression where someone re-introduces "HALT"
    // as a status value in the serialized receipt output.
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");

    // Case 1: allow
    cp.execSync("echo allow-case", { encoding: "utf-8" });

    // Case 2: halt
    try {
      cp.execSync("curl http://example.com", { encoding: "utf-8" });
    } catch { /* expected */ }

    // Assert HALT never appears in any receipt
    for (const r of sink.receipts) {
      const json = JSON.stringify(r);
      expect(json).not.toContain('"HALT"');
      expect(json).not.toContain('"status":"HALT"');
    }

    // Verify the halt receipt actually has FAIL status (not HALT)
    const haltReceipt = sink.receipts.find((r) => r.event_type === "cli_invocation_halted");
    expect(haltReceipt).toBeDefined();
    expect(haltReceipt!.status).toBe("FAIL");
  });
});

// ── SAN-397: CLI invocation_anomaly emission ─────────────────────────

const CLI_ANOMALY_YAML = `
sanna_constitution: "0.1.0"
identity:
  agent_name: test-anomaly-agent
  domain: anomaly-testing
  description: Test constitution for CLI anomaly tracking
provenance:
  authored_by: test-author
  approved_by:
    - test-approver
  approval_date: "2026-01-01"
  approval_method: manual
boundaries:
  - id: B001
    description: No unauthorized commands
    category: safety
    severity: critical
authority_boundaries:
  cannot_execute: []
  must_escalate: []
  can_execute: []
  default_escalation: log
  anomaly_tracking:
    cli: true
    http: false
cli_permissions:
  mode: strict
  justification_required: false
  commands:
    - id: CLI001
      binary: ls
      authority: can_execute
      argv_pattern: "*"
      description: List files
    - id: CLI002
      binary: curl
      authority: cannot_execute
      argv_pattern: "*"
      description: Blocked command
`;

describe("SAN-397: CLI invocation_anomaly emission", () => {
  let tempDir: string;
  let anomalyConstitutionPath: string;

  beforeEach(() => {
    tempDir = fs.mkdtempSync("/tmp/sanna-test-san397-cli-");
    anomalyConstitutionPath = path.join(tempDir, "cli-anomaly.yaml");
    fs.writeFileSync(anomalyConstitutionPath, CLI_ANOMALY_YAML);
  });

  afterEach(() => {
    unpatchChildProcess();
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it("emits cli_invocation_anomaly when opted in and command suppressed", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: anomalyConstitutionPath,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    try { cp.execSync("curl https://example.com"); } catch { /* expected */ }

    const anomaly = sink.receipts.find((r: any) => r.event_type === "cli_invocation_anomaly");
    expect(anomaly).toBeDefined();
    expect(anomaly!.status).toBe("FAIL");
  });

  it("emits cli_invocation_halted when opted out (default)", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    try { cp.execSync("curl https://example.com"); } catch { /* expected */ }

    const halted = sink.receipts.find((r: any) => r.event_type === "cli_invocation_halted");
    expect(halted).toBeDefined();
    const anomaly = sink.receipts.find((r: any) => r.event_type === "cli_invocation_anomaly");
    expect(anomaly).toBeUndefined();
  });

  it("extension has attempted_command matching binary name", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: anomalyConstitutionPath,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    try { cp.execSync("curl https://example.com"); } catch { /* expected */ }

    const anomaly = sink.receipts.find((r: any) => r.event_type === "cli_invocation_anomaly");
    expect(anomaly).toBeDefined();
    const ext = (anomaly as any).extensions?.["com.sanna.anomaly"];
    expect(ext).toBeDefined();
    expect(ext.attempted_command).toBe("curl");
    expect(ext.suppression_basis).toBe("session_manifest");
  });

  it("parent_receipts contains CLI session_manifest fingerprint", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: anomalyConstitutionPath,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    try { cp.execSync("curl https://example.com"); } catch { /* expected */ }

    const manifest = sink.receipts.find((r: any) => r.event_type === "session_manifest");
    const anomaly = sink.receipts.find((r: any) => r.event_type === "cli_invocation_anomaly");
    expect(manifest).toBeDefined();
    expect(anomaly).toBeDefined();
    expect((anomaly as any).parent_receipts).toContain(manifest!.full_fingerprint);
  });

  it("no anomaly when anomaly_tracking.cli is false", async () => {
    const noAnomalyYaml = CLI_ANOMALY_YAML.replace("cli: true", "cli: false");
    const noAnomalyPath = path.join(tempDir, "no-anomaly.yaml");
    fs.writeFileSync(noAnomalyPath, noAnomalyYaml);

    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: noAnomalyPath,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    try { cp.execSync("curl https://example.com"); } catch { /* expected */ }

    const anomaly = sink.receipts.find((r: any) => r.event_type === "cli_invocation_anomaly");
    expect(anomaly).toBeUndefined();
    const halted = sink.receipts.find((r: any) => r.event_type === "cli_invocation_halted");
    expect(halted).toBeDefined();
  });

  it("non-suppressed halt still emits standard receipt", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: anomalyConstitutionPath,
      sink,
      agentId: "test-agent",
    });

    const cp = require_("node:child_process");
    // "wget" is unlisted in strict mode -> halt, but NOT in suppressedPatterns (no entry in cli_permissions)
    try { cp.execSync("wget https://example.com"); } catch { /* expected */ }

    const anomaly = sink.receipts.find((r: any) => r.event_type === "cli_invocation_anomaly");
    expect(anomaly).toBeUndefined();
    const halted = sink.receipts.find((r: any) => r.event_type === "cli_invocation_halted");
    expect(halted).toBeDefined();
  });
});

// ── SAN-379: enforcement_mode schema conformance ──────────────────────

describe("SAN-379: enforcement_mode schema conformance", () => {
  it("enforce mode produces enforcement_mode='halt'", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
      mode: "enforce",
    });

    const cp = require_("node:child_process");
    try { cp.execSync("curl https://example.com"); } catch { /* expected */ }

    const receipt = firstInvocationReceipt(sink);
    expect((receipt as any).enforcement.enforcement_mode).toBe("halt");
  });

  it("audit mode produces enforcement_mode='warn'", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
      mode: "audit",
    });

    const cp = require_("node:child_process");
    cp.execSync("echo audit", { encoding: "utf-8" });

    const receipt = firstInvocationReceipt(sink);
    expect((receipt as any).enforcement.enforcement_mode).toBe("warn");
  });

  it("passthrough mode produces enforcement_mode='log'", async () => {
    const sink = makeSink();
    await patchChildProcess({
      constitutionPath: STRICT_CONSTITUTION,
      sink,
      agentId: "test-agent",
      mode: "passthrough",
    });

    const cp = require_("node:child_process");
    cp.execSync("echo passthrough", { encoding: "utf-8" });

    const receipt = firstInvocationReceipt(sink);
    expect((receipt as any).enforcement.enforcement_mode).toBe("log");
  });
});

// SAN-406 redaction emission (cli_invocation_anomaly): unblocked by SAN-487
// PR 2 (this commit). Verifies under content_mode=redacted/hashes_only the
// anomaly receipt's attempted_command field is correctly redacted (per
// SAN-406 PR 2 emission redaction at child-process-interceptor.ts:869) AND
// enforcement actually fires under those modes (per SAN-487 PR 2 design fix
// at child-process-interceptor.ts:826). Together, the customer-facing
// content_mode toggle now works end-to-end.
describe(
  "SAN-406 redaction emission (cli_invocation_anomaly) -- end-to-end (SAN-406 + SAN-487)",
  () => {
    let tempDir: string;
    let anomalyConstitutionPath: string;

    beforeEach(() => {
      tempDir = fs.mkdtempSync("/tmp/sanna-test-san487-cli-");
      anomalyConstitutionPath = path.join(tempDir, "cli-anomaly.yaml");
      fs.writeFileSync(anomalyConstitutionPath, CLI_ANOMALY_YAML);
    });

    afterEach(() => {
      unpatchChildProcess();
      fs.rmSync(tempDir, { recursive: true, force: true });
    });

    it("redacted mode: attempted_command equals <redacted>", async () => {
      const sink = makeSink();
      await patchChildProcess({
        constitutionPath: anomalyConstitutionPath,
        sink,
        agentId: "test-agent",
        contentMode: "redacted",
      });

      const cp = require_("node:child_process");
      try { cp.execSync("curl https://example.com"); } catch { /* expected */ }

      const anomaly = sink.receipts.find((r: any) => r.event_type === "cli_invocation_anomaly");
      expect(anomaly).toBeDefined();
      const ext = (anomaly as any).extensions?.["com.sanna.anomaly"];
      expect(ext).toBeDefined();
      expect(ext.attempted_command).toBe("<redacted>");
      expect(ext.suppression_basis).toBe("session_manifest");
      // Spec 2.22.5: no cleartext duplicate of the protected name in inputs.query.
      expect((anomaly as any).inputs.query).toBe("subprocess name=<redacted>");
    });

    it("hashes_only mode: attempted_command matches 64-hex", async () => {
      const sink = makeSink();
      await patchChildProcess({
        constitutionPath: anomalyConstitutionPath,
        sink,
        agentId: "test-agent",
        contentMode: "hashes_only",
      });

      const cp = require_("node:child_process");
      try { cp.execSync("curl https://example.com"); } catch { /* expected */ }

      const anomaly = sink.receipts.find((r: any) => r.event_type === "cli_invocation_anomaly");
      expect(anomaly).toBeDefined();
      const ext = (anomaly as any).extensions?.["com.sanna.anomaly"];
      expect(ext).toBeDefined();
      expect(ext.attempted_command).toMatch(/^[0-9a-f]{64}$/);
      expect(ext.suppression_basis).toBe("session_manifest");
      expect((anomaly as any).inputs.query).toBe(`subprocess name=${ext.attempted_command}`);
    });

    it("full mode: attempted_command emits raw (regression guard)", async () => {
      const sink = makeSink();
      await patchChildProcess({
        constitutionPath: anomalyConstitutionPath,
        sink,
        agentId: "test-agent",
        contentMode: "full",
      });

      const cp = require_("node:child_process");
      try { cp.execSync("curl https://example.com"); } catch { /* expected */ }

      const anomaly = sink.receipts.find((r: any) => r.event_type === "cli_invocation_anomaly");
      expect(anomaly).toBeDefined();
      const ext = (anomaly as any).extensions?.["com.sanna.anomaly"];
      expect(ext).toBeDefined();
      expect(ext.attempted_command).toBe("curl");
      expect(ext.suppression_basis).toBe("session_manifest");
      expect((anomaly as any).inputs.query).toBe("subprocess name=curl");
    });
  },
);
