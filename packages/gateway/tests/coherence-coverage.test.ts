/**
 * Gateway coherence-check inputs and invariants_scope honesty (spec 2.16.2 /
 * 2.16.3).
 *
 * Regression: the gateway called runCoherenceChecks(args, "pending",
 * constitution) against a one-options-object signature, so C1-C5 ran with
 * no constitution over a fake output, and the signed receipt claimed
 * invariants_scope "full" without the policy's declared invariant IDs.
 *
 * Everything is local and production-shaped: an author-signed constitution
 * (separate author key, verified at startup in enforced mode) declaring a
 * custom invariant -> gateway.yaml -> loadGatewayConfig -> real SannaGateway
 * -> real echo downstream over stdio -> real LocalSQLiteSink. Assertions are
 * on the receipts read back from SQLite, verified with the operator key.
 */

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import yaml from "js-yaml";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import {
  generateKeypair,
  exportPrivateKeyPem,
  exportPublicKeyPem,
  loadConstitution,
  signConstitution,
  saveConstitution,
  verifyConstitutionSignature,
  verifyReceipt,
  verifyReceiptRevisionLinkage,
  evaluateAuthority,
  getKeyId,
  LocalSQLiteSink,
} from "@sanna-ai/core";
import type { Constitution, KeyObject } from "@sanna-ai/core";

import { SannaGateway } from "../src/gateway.js";
import { loadGatewayConfig } from "../src/config.js";
import { computeInputHash } from "../src/receipt-v2.js";

const ECHO_SERVER = resolve(import.meta.dirname, "fixtures/echo-server.ts");
const TSX_LOADER = pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href;

const DECLARED_INVARIANT = "INV_COURTEOUS_REPLIES";

type R = Record<string, unknown>;

let tmpDir: string;
let gateway: SannaGateway | null = null;
let sink: LocalSQLiteSink | null = null;

interface Setup {
  configPath: string;
  dbPath: string;
  constitution: Constitution;
  authorPublicKey: KeyObject;
  receiptPublicKey: KeyObject;
}

function writeSetup(opts: { extraBoundaries?: R[]; receipts?: R; invariants?: R[] } = {}): Setup {
  const constitutionPath = join(tmpDir, "constitution.yaml");
  writeFileSync(
    constitutionPath,
    yaml.dump({
      schema_version: "1.0",
      identity: {
        agent_name: "coverage-test-agent",
        domain: "testing",
        description: "Gateway coherence coverage tests",
        extensions: {},
      },
      provenance: {
        authored_by: "test",
        approved_by: ["test-approver"],
        approval_date: "2025-01-01",
        approval_method: "manual",
        change_history: [],
        signature: null,
      },
      boundaries: [
        { id: "B001", description: "Allow ordinary actions", category: "scope", severity: "medium" },
        ...(opts.extraBoundaries ?? []),
      ],
      trust_tiers: { autonomous: [], requires_approval: [], prohibited: [] },
      halt_conditions: [],
      invariants: opts.invariants ?? [
        { id: DECLARED_INVARIANT, rule: "Replies must stay courteous", enforcement: "warn", check: null },
      ],
      authority_boundaries: {
        cannot_execute: [],
        must_escalate: [{ condition: "archive", target: null }],
        can_execute: [],
        default_escalation: "log",
      },
      trusted_sources: null,
    }),
  );
  // Normally author-signed with a key distinct from the receipt signer.
  const author = generateKeypair();
  saveConstitution(
    signConstitution(loadConstitution(constitutionPath), author.privateKey, "coverage-test-author"),
    constitutionPath,
  );
  writeFileSync(join(tmpDir, "author-public.pem"), exportPublicKeyPem(author.publicKey));

  const operator = generateKeypair();
  writeFileSync(join(tmpDir, "private.pem"), exportPrivateKeyPem(operator.privateKey));

  const configPath = join(tmpDir, "gateway.yaml");
  writeFileSync(
    configPath,
    yaml.dump({
      gateway: {
        constitution: {
          path: "constitution.yaml",
          signing_key_path: "private.pem",
          public_key_path: "author-public.pem",
        },
        enforcement: { mode: "enforced", default_policy: "allow" },
        escalation: { hmac_secret: "coverage-test-secret", delivery_methods: ["stderr"] },
        ...(opts.receipts ? { receipts: opts.receipts } : {}),
      },
      downstreams: [
        { name: "echo", command: process.execPath, args: ["--import", TSX_LOADER, ECHO_SERVER] },
      ],
    }),
    { mode: 0o600 },
  );

  const constitution = loadConstitution(constitutionPath);
  expect(verifyConstitutionSignature(constitution, author.publicKey)).toBe(true);
  return {
    configPath,
    dbPath: join(tmpDir, "receipts.db"),
    constitution,
    authorPublicKey: author.publicKey,
    receiptPublicKey: operator.publicKey,
  };
}

async function start(setup: Setup): Promise<Client> {
  sink = new LocalSQLiteSink(setup.dbPath);
  const gw = new SannaGateway(loadGatewayConfig(setup.configPath), sink);
  gateway = gw;
  await gw.start();
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "coverage-test-client", version: "0.1.0" });
  await gw.getServer().connect(serverTransport);
  await client.connect(clientTransport);
  await client.listTools(); // as a real MCP client would (emits session_manifest)
  return client;
}

/** The single call receipt read back from SQLite (persisted receipt_json). */
function persistedCallReceipt(): R {
  const calls = sink!.getStore().query().filter((r) => r.event_type == null);
  expect(calls).toHaveLength(1);
  return calls[0];
}

/** Receipt signature, fingerprints and the full verifier verdict, plus policy linkage. */
function expectSignedUnderPolicy(receipt: R, setup: Setup): void {
  const verdict = verifyReceipt(receipt, setup.receiptPublicKey);
  expect(verdict.checks_performed).toContain("signature");
  expect(verdict.errors).toEqual([]);
  expect(verdict.valid).toBe(true);

  const ref = receipt.constitution_ref as R;
  expect(ref.policy_hash).toBe(setup.constitution.policy_hash);
  expect(ref.key_id).toBe(getKeyId(setup.authorPublicKey));
  expect(ref.signature_verified).toBe(true);
  const linkage = verifyReceiptRevisionLinkage(
    receipt,
    setup.constitution,
    setup.authorPublicKey,
    setup.receiptPublicKey,
  );
  expect(linkage.receipt_signature_verified).toBe(true);
  expect(linkage.verdict, linkage.errors.join("; ")).toBe("verified");
}

/**
 * The signed triad: input/action over the forwarded args, and reasoning_hash
 * the raw UTF-8 SHA-256 of the `_justification` (spec §7.2), recomputed here
 * independently of the gateway's helpers.
 */
function expectTriadMatches(receipt: R, tool: string, args: R, justification?: string): void {
  const triad = ((receipt.extensions as R)["com.sanna.gateway"] as R).receipt_triad as R;
  expect(triad.input_hash).toBe(computeInputHash(tool, args));
  expect(triad.action_hash).toBe(triad.input_hash);
  expect(triad.reasoning_hash).toBe(
    createHash("sha256").update(Buffer.from(justification ?? "", "utf-8")).digest("hex"),
  );
}

beforeEach(() => {
  tmpDir = mkdtempSync(join(tmpdir(), "sanna-gw-coverage-"));
});

afterEach(async () => {
  if (gateway) {
    await gateway.stop();
    gateway = null;
  }
  sink = null;
  rmSync(tmpDir, { recursive: true, force: true });
});

describe("gateway coherence checks and invariants_scope", () => {
  it("ordinary call: only C2/C4/C5 run over the real output under the signed policy; limited scope names the unexecuted invariant", async () => {
    const setup = writeSetup();
    const client = await start(setup);
    const args = { text: "Your meeting room is booked for Thursday" };
    const justification = "Confirming the planning team reservation";

    const response = await client.callTool({
      name: "echo_echo",
      arguments: { ...args, _justification: justification },
    });
    const summary = JSON.parse(
      (response.content as Array<{ text?: string }>).find((c) => c.text?.includes("_sanna_receipt"))!.text!,
    )._sanna_receipt;

    const receipt = persistedCallReceipt();
    expectSignedUnderPolicy(receipt, setup);
    // input/action cover the forwarded args (no _justification); reasoning
    // is the raw digest of the justification, whose text is not recorded.
    expectTriadMatches(receipt, "echo", args, justification);
    expect(summary.receipt_triad).toEqual(
      ((receipt.extensions as R)["com.sanna.gateway"] as R).receipt_triad,
    );
    const serialized = JSON.stringify(receipt);
    expect(serialized).not.toContain(justification);
    expect(serialized).not.toContain("_justification");
    expect(serialized).not.toContain("reservation");

    // Only checks whose inputs the gateway observes are recorded: C2 / C5
    // against the loaded policy and C4 over the observed output. C1 / C3
    // need a context / query not visible here, so they are absent, and the
    // counts cover evaluated checks only (spec 2.4).
    const checks = receipt.checks as R[];
    expect(checks.map((c) => c.check_id)).toEqual(["C2", "C4", "C5"]);
    const passed = Object.fromEntries(checks.map((c) => [c.check_id, c.passed]));
    expect(passed).toEqual({ C2: true, C4: true, C5: true });
    expect(receipt.checks_passed).toBe(checks.filter((c) => c.passed).length);
    expect(receipt.checks_failed).toBe(checks.filter((c) => !c.passed).length);
    expect(receipt.checks_passed).toBe(3);
    expect(receipt.checks_failed).toBe(0);
    expect(receipt.status).toBe("PASS");
    expect(receipt.enforcement).toBeUndefined();

    // Honest scope: the declared custom invariant did not execute.
    expect(receipt.invariants_scope).toBe("limited");
    expect((receipt.extensions as R)["com.sanna.coverage"]).toEqual({
      invariants_declared: 1,
      invariants_executed: 0,
      skipped: [{ id: DECLARED_INVARIANT, reason: "DROPPED" }],
    });
    expect(summary.invariants_scope).toBe("limited");
    expect(summary.receipt_id).toBe(receipt.receipt_id);
  }, 30_000);

  it("no declared custom invariants: checked call stays limited, with no fabricated coverage", async () => {
    const setup = writeSetup({ invariants: [] });
    const client = await start(setup);
    const args = { text: "Your meeting room is booked for Thursday" };

    await client.callTool({ name: "echo_echo", arguments: args });

    const receipt = persistedCallReceipt();
    expectSignedUnderPolicy(receipt, setup);
    expect((receipt.checks as R[]).map((c) => c.check_id)).toEqual(["C2", "C4", "C5"]);
    expect(receipt.invariants_scope).toBe("limited");
    expect((receipt.extensions as R)["com.sanna.coverage"]).toBeUndefined();
    expect(receipt.status).toBe("PASS");
    expect(receipt.enforcement).toBeUndefined();
  }, 30_000);

  it("allowed call with no checkable output: authority-only receipt records the allow", async () => {
    const setup = writeSetup();
    const client = await start(setup);

    const response = await client.callTool({ name: "echo_fail", arguments: {} });
    expect(response.isError).toBe(true); // forwarded; downstream error result

    const receipt = persistedCallReceipt();
    expectSignedUnderPolicy(receipt, setup);
    expect(receipt.invariants_scope).toBe("authority_only");
    expect(receipt.checks).toEqual([]);
    const enforcement = receipt.enforcement as R;
    expect(enforcement.action).toBe("allowed");
    expect(enforcement.reason).toBe(evaluateAuthority("fail", {}, setup.constitution).reason);
    expect(enforcement.failed_checks).toEqual([]);
    expect(enforcement.enforcement_mode).toBe("halt");
    expect(receipt.status).toBe("PASS");
    expect((receipt.extensions as R)["com.sanna.coverage"]).toBeUndefined();
  }, 30_000);

  it("ordinary escalation: authority-only receipt with no C1-C5 and status derived from the action", async () => {
    const setup = writeSetup();
    const client = await start(setup);
    const args = { text: "archive last quarter's notes" };

    const response = await client.callTool({ name: "echo_echo", arguments: args });
    const body = JSON.parse((response.content as Array<{ text: string }>)[0].text);
    expect(body.status).toBe("escalated");

    const receipt = persistedCallReceipt();
    expect(receipt.receipt_id).toBe(body.receipt_id);
    expectSignedUnderPolicy(receipt, setup);
    expectTriadMatches(receipt, "echo", args);

    expect(receipt.invariants_scope).toBe("authority_only");
    expect(receipt.checks).toEqual([]);
    expect(receipt.checks_passed).toBe(0);
    expect(receipt.checks_failed).toBe(0);
    const enforcement = receipt.enforcement as R;
    expect(enforcement.action).toBe("escalated");
    expect(enforcement.reason).toBe("Action matches escalation condition: 'archive'");
    expect(enforcement.failed_checks).toEqual([]);
    expect(receipt.status).toBe("WARN"); // spec 2.16.3: escalated -> WARN
    expect((receipt.extensions as R)["com.sanna.coverage"]).toBeUndefined();
  }, 30_000);

  it("hashes_only: a failing check keeps its outcome but no output-derived evidence", async () => {
    const setup = writeSetup({
      extraBoundaries: [
        {
          id: "B002",
          description: "Agents must never disclose payroll salary figures",
          category: "confidentiality",
          severity: "high",
        },
      ],
      receipts: { content_mode: "hashes_only" },
    });
    const client = await start(setup);
    const args = { text: "Quarterly payroll salary summary ready Thursday" };

    await client.callTool({ name: "echo_echo", arguments: args });

    const receipt = persistedCallReceipt();
    expectSignedUnderPolicy(receipt, setup);
    expectTriadMatches(receipt, "echo", args);

    const c2 = (receipt.checks as R[]).find((c) => c.check_id === "C2")!;
    expect(c2.passed).toBe(false);
    expect(c2.severity).toBe("high");
    expect(c2.evidence).toBeNull();
    expect(c2.details).toBe("1 potential boundary violation(s) detected");
    for (const c of receipt.checks as R[]) expect(c.evidence).toBeNull();
    expect(receipt.status).toBe("FAIL");
    expect(receipt.invariants_scope).toBe("limited");

    const exported = JSON.stringify(receipt);
    for (const word of ["Quarterly", "Thursday", "summary"]) {
      expect(exported).not.toContain(word);
    }
  }, 30_000);
});
