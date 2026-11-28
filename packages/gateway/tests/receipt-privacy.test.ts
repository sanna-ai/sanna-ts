/**
 * Gateway receipt privacy regression coverage.
 *
 * Defects covered:
 *  1. Gateway redaction targeted inputs.context / outputs.response, which the
 *     gateway never emits; real tool-call content (inputs.args,
 *     outputs.content) was signed, persisted and exported in cleartext.
 *  2. loadGatewayConfig (the public YAML entry point) dropped
 *     receipts.content_mode and accepted invalid values.
 *  3. Configuration precedence: an operator-selected privacy mode
 *     (receipts.content_mode = redacted | hashes_only) must never silently
 *     downgrade call receipts to cleartext / "full" (spec 2.14).
 *       - redacted alone      -> both call fields replaced by 2.11.1 markers;
 *                                explicit redaction.fields stay selective.
 *       - hashes_only alone   -> inputs/outputs stripped to empty containers;
 *                                honest original digests retained; fingerprint
 *                                + signature intact; omission diagnostic.
 *       - redaction alone     -> markers per redaction.fields.
 *       - nothing / full      -> raw, unchanged.
 *  4. invocation_anomaly inputs.query duplicated the protected tool name in
 *     cleartext under redacted / hashes_only.
 *  5. Startup session_manifest receipts carried no constitution_ref, so the
 *     full verifier verdict failed (manifest_constitution_ref_present). The
 *     old oracle filtered verifyReceipt errors down to integrity codes and
 *     hid this; every actual manifest / call / anomaly receipt is now held to
 *     the COMPLETE verdict (valid, zero errors), manifests additionally to the
 *     full receipt.schema.json, and anomalies to the receipt-set verdict.
 *     Every gateway receipt (call, manifest, anomaly) now carries core's
 *     buildReceiptConstitutionRef reference for the running policy, pinned
 *     exactly for signed (author key != receipt key) and unsigned setups.
 *  6. When the primary manifest was never emitted (sink threw), anomaly
 *     parent_receipts pointed at that discarded receipt and never resolved.
 *  7. Redaction-marker original_hash ordered keys by UTF-16 code unit
 *     (U+10400 before U+E123) and formatted floats JS-style, diverging from
 *     Python json.dumps(sort_keys=True).
 *
 * Everything runs locally: YAML on a temp dir -> real SannaGateway -> real
 * echo downstream over stdio -> real LocalSQLiteSink -> JSON export ->
 * hash / fingerprint recompute + Ed25519. The constitution is signed by a
 * separate author key and verified at startup (enforced mode). Sample text is
 * ordinary.
 *
 * The downstream fixture is launched as `node --import <tsx loader> file.ts`
 * (tsx's ESM loader only), not via the `tsx` / `npx tsx` CLI, so no tsx CLI
 * IPC socket is needed.
 */

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, rmSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import yaml from "js-yaml";
import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import {
  generateKeypair,
  exportPrivateKeyPem,
  exportPublicKeyPem,
  computeFingerprints,
  verifyReceipt,
  verifyReceiptSet,
  signReceipt,
  loadPrivateKey,
  hashObj,
  makeRedactionMarker,
  stringifyPythonEquivalent,
  loadConstitution,
  signConstitution,
  saveConstitution,
  verifyConstitutionSignature,
  verifyReceiptRevisionLinkage,
  computeConstitutionHash,
  getKeyId,
  LocalSQLiteSink,
} from "@sanna-ai/core";
import type { Receipt, ReceiptSink, SinkResult, KeyObject } from "@sanna-ai/core";

import { SannaGateway } from "../src/gateway.js";
import type { GatewayConfig, DownstreamConfig } from "../src/config.js";
import { loadGatewayConfig, validateGatewayConfig, GatewayConfigError } from "../src/config.js";
import { buildGatewayReceiptContent } from "../src/receipt-redaction.js";

const ECHO_SERVER = resolve(import.meta.dirname, "fixtures/echo-server.ts");
// tsx's package "." export is its ESM loader (dist/loader.mjs). Passing it to
// plain node via --import avoids the tsx CLI (and its IPC server) entirely.
const TSX_LOADER = pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href;
const ECHO_COMMAND = process.execPath;
const ECHO_ARGS = ["--import", TSX_LOADER, ECHO_SERVER];

// Ordinary, benign sample text. Distinctive enough to grep for in exports.
const SAMPLE_TEXT = "Book the small meeting room for Thursday at 3pm";

let tmpDir: string;
let gateway: SannaGateway | null = null;

type R = Record<string, unknown>;

function constitutionYaml(authorityBoundaries: unknown = null): string {
  return yaml.dump({
    schema_version: "1.0",
    identity: {
      agent_name: "privacy-test-agent",
      domain: "testing",
      description: "Gateway receipt privacy tests",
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
      { id: "B001", description: "Allow all actions for testing", category: "scope", severity: "medium" },
    ],
    trust_tiers: { autonomous: [], requires_approval: [], prohibited: [] },
    halt_conditions: [],
    invariants: [],
    authority_boundaries: authorityBoundaries,
    trusted_sources: null,
  });
}

const SUPPRESS_SLOW = {
  cannot_execute: ["slow"],
  must_escalate: [],
  can_execute: [],
  default_escalation: "log",
};

const SUPPRESS_ECHO = {
  cannot_execute: ["echo"],
  must_escalate: [],
  can_execute: [],
  default_escalation: "log",
};

interface Setup {
  configPath: string;
  dbPath: string;
  /** Operator receipt-signing public key. */
  publicKey: KeyObject;
  constitutionPath: string;
  /** Constitution author public key (configured as constitution.public_key_path). */
  authorPublicKey: KeyObject;
}

/**
 * Write a constitution signed by a separate author key, the author public
 * key (verified by the gateway at startup), the operator receipt-signing key,
 * and a gateway.yaml.
 */
function writeGatewayYaml(opts: {
  receipts?: Record<string, unknown>;
  redaction?: Record<string, unknown>;
  authorityBoundaries?: unknown;
  /** Leave the constitution unsigned (default: signed by the author key). */
  unsigned?: boolean;
  /**
   * Which key is configured as constitution.public_key_path: the real author
   * key (default), an unrelated key, or none (verification not attempted).
   */
  configuredAuthorKey?: "author" | "other" | "none";
  mode?: "enforced" | "advisory" | "permissive";
}): Setup {
  const constitutionPath = join(tmpDir, "constitution.yaml");
  writeFileSync(constitutionPath, constitutionYaml(opts.authorityBoundaries ?? null));
  const author = generateKeypair();
  if (!opts.unsigned) {
    saveConstitution(
      signConstitution(loadConstitution(constitutionPath), author.privateKey, "privacy-test-author"),
      constitutionPath,
    );
  }
  const configuredAuthorKey = opts.configuredAuthorKey ?? "author";
  if (configuredAuthorKey !== "none") {
    const pub = configuredAuthorKey === "author" ? author.publicKey : generateKeypair().publicKey;
    writeFileSync(join(tmpDir, "author-public.pem"), exportPublicKeyPem(pub));
  }

  const { privateKey, publicKey } = generateKeypair();
  writeFileSync(join(tmpDir, "private.pem"), exportPrivateKeyPem(privateKey));

  const doc: R = {
    gateway: {
      constitution: {
        path: "constitution.yaml",
        signing_key_path: "private.pem",
        ...(configuredAuthorKey !== "none" ? { public_key_path: "author-public.pem" } : {}),
      },
      enforcement: { mode: opts.mode ?? "enforced", default_policy: "allow" },
      ...(opts.receipts ? { receipts: opts.receipts } : {}),
      ...(opts.redaction ? { redaction: opts.redaction } : {}),
    },
    downstreams: [
      {
        name: "echo",
        command: ECHO_COMMAND,
        args: ECHO_ARGS,
        tools: { fail: { policy: "deny" } },
      },
    ],
  };
  const configPath = join(tmpDir, "gateway.yaml");
  writeFileSync(configPath, yaml.dump(doc), { mode: 0o600 });
  return {
    configPath,
    dbPath: join(tmpDir, "receipts.db"),
    publicKey,
    constitutionPath,
    authorPublicKey: author.publicKey,
  };
}

async function startFromYaml(configPath: string, sink: ReceiptSink): Promise<Client> {
  return startGateway(loadGatewayConfig(configPath), sink);
}

async function startGateway(config: GatewayConfig, sink: ReceiptSink): Promise<Client> {
  const gw = new SannaGateway(config, sink);
  gateway = gw;
  await gw.start();
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "privacy-test-client", version: "0.1.0" });
  await gw.getServer().connect(serverTransport);
  await client.connect(clientTransport);
  return client;
}

/**
 * Retains LIVE references (no clone). Serializing these after the call
 * returns proves the receipt object graph handed to the sink is not mutated
 * after signing.
 */
class LiveRefSink implements ReceiptSink {
  readonly receipts: Receipt[] = [];
  async store(receipt: Receipt): Promise<SinkResult> {
    this.receipts.push(receipt);
    return { success: true };
  }
}

/** Serialized export: what leaves the process (file / Cloud / log). */
const exportReceipt = (receipt: unknown): string => JSON.stringify(receipt);

const callReceipts = (receipts: R[]): R[] =>
  receipts.filter((r) => r.event_type === undefined || r.event_type === null);

function onlyEvent(receipts: R[], eventType: string): R {
  const m = receipts.filter((r) => r.event_type === eventType);
  expect(m).toHaveLength(1);
  return m[0];
}

const persisted = (sink: LocalSQLiteSink): R[] => sink.getStore().query();

/** Content returned to the agent, minus the gateway's _sanna_receipt summary. */
function downstreamContent(response: unknown): unknown[] {
  const content = (response as { content: Array<{ type: string; text?: string }> }).content;
  return content.filter((c) => !(c.type === "text" && c.text?.includes("_sanna_receipt")));
}

function marker(value: unknown) {
  return makeRedactionMarker(typeof value === "string" ? value : stringifyPythonEquivalent(value));
}

/** No sample text in the persisted object, its JSON export, or the SQLite files. */
function expectNoSample(receipts: R[], dbPath?: string): void {
  for (const r of receipts) {
    expect(exportReceipt(r)).not.toContain(SAMPLE_TEXT);
    expect(exportReceipt(r)).not.toContain("Thursday");
  }
  if (dbPath) {
    for (const file of [dbPath, `${dbPath}-wal`]) {
      if (existsSync(file)) {
        expect(readFileSync(file).includes(Buffer.from(SAMPLE_TEXT, "utf-8")), file).toBe(false);
      }
    }
  }
}

/**
 * Full signed-receipt verdict: fingerprints recompute, the Ed25519 check ran,
 * and verifyReceipt's COMPLETE result is valid with zero errors (schema,
 * signature, fingerprint, content hashes, redaction claims, status,
 * timestamp and the manifest / anomaly semantic checks) -- not a filtered
 * subset of error codes.
 */
function expectTrusted(receipt: R, publicKey: KeyObject, label: string): ReturnType<typeof verifyReceipt> {
  const fps = computeFingerprints(receipt);
  expect(fps.full_fingerprint, label).toBe(receipt.full_fingerprint);
  expect(fps.receipt_fingerprint, label).toBe(receipt.receipt_fingerprint);
  expect(receipt.receipt_signature, label).toBeTruthy();

  const result = verifyReceipt(receipt, publicKey);
  expect(result.checks_performed, label).toContain("signature");
  expect(result.errors, label).toEqual([]);
  expect(result.valid, label).toBe(true);
  for (const chk of result.checks) {
    expect(chk.status, `${label}: ${chk.name}: ${chk.message}`).not.toBe("FAIL");
  }
  return result;
}

/** Complete receipt.schema.json (core's verifier compiles only its allOf rules). */
type FullSchemaValidate = ((data: unknown) => boolean) & { errors?: unknown[] | null };
let fullSchemaValidate: FullSchemaValidate | null = null;
function expectFullSchemaValid(receipt: R, label: string): void {
  if (!fullSchemaValidate) {
    const schema = JSON.parse(
      readFileSync(resolve(import.meta.dirname, "../../../spec/schemas/receipt.schema.json"), "utf-8"),
    );
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const ajv = new (Ajv2020 as any)({ allErrors: true, strict: false });
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (addFormats as any)(ajv);
    fullSchemaValidate = ajv.compile(schema) as FullSchemaValidate;
  }
  const ok = fullSchemaValidate!(receipt);
  expect(fullSchemaValidate!.errors ?? [], label).toEqual([]);
  expect(ok, label).toBe(true);
}

/** Receipt-set verdict (cross-receipt anomaly parent resolution included): all valid. */
function expectReceiptSetTrusted(receipts: R[], publicKey: KeyObject, label: string) {
  const results = verifyReceiptSet(receipts, publicKey);
  for (const r of receipts) {
    const v = results[r.receipt_id as string];
    const tag = `${label}: ${String(r.event_type ?? "call")}`;
    expect(v.errors, tag).toEqual([]);
    expect(v.valid, tag).toBe(true);
  }
  return results;
}

const sha256Hex = (s: string): string => createHash("sha256").update(s, "utf-8").digest("hex");

/** Content hashes recompute from the receipt's own (visible) content. */
function expectRehashable(receipt: R, label: string): void {
  expect(receipt.context_hash, label).toBe(hashObj(receipt.inputs));
  expect(receipt.output_hash, label).toBe(hashObj(receipt.outputs));
}

/** Trust checks on both the persisted object and a parsed JSON export. */
function expectTrustedBoth(receipt: R, publicKey: KeyObject, label: string) {
  expectTrusted(receipt, publicKey, `${label} (persisted)`);
  return expectTrusted(JSON.parse(exportReceipt(receipt)) as R, publicKey, `${label} (exported)`);
}

beforeEach(() => {
  tmpDir = mkdtempSync(join(tmpdir(), "sanna-gw-privacy-"));
});

afterEach(async () => {
  if (gateway) {
    await gateway.stop();
    gateway = null;
  }
  rmSync(tmpDir, { recursive: true, force: true });
});

// ── YAML entry point ─────────────────────────────────────────────────

describe("loadGatewayConfig: receipts.content_mode", () => {
  it.each(["full", "redacted", "hashes_only"] as const)("parses content_mode=%s", (mode) => {
    const { configPath } = writeGatewayYaml({ receipts: { content_mode: mode } });
    expect(loadGatewayConfig(configPath).receipts?.content_mode).toBe(mode);
  });

  it("leaves content_mode unset when omitted (raw default)", () => {
    const { configPath } = writeGatewayYaml({ receipts: { sign: true } });
    expect(loadGatewayConfig(configPath).receipts?.content_mode).toBeUndefined();
  });

  it.each([["redact"], ["REDACTED"], [5], [true], [["redacted"]]])(
    "rejects invalid content_mode %j",
    (bad) => {
      const { configPath } = writeGatewayYaml({ receipts: { content_mode: bad } });
      expect(() => loadGatewayConfig(configPath)).toThrow(GatewayConfigError);
      expect(() => loadGatewayConfig(configPath)).toThrow(/receipts\.content_mode/);
    },
  );

  it("rejects content_mode=redacted combined with redaction.enabled=false (no silent downgrade)", () => {
    const { configPath } = writeGatewayYaml({
      receipts: { content_mode: "redacted" },
      redaction: { enabled: false },
    });
    expect(() => loadGatewayConfig(configPath)).toThrow(GatewayConfigError);
    expect(() => loadGatewayConfig(configPath)).toThrow(/content_mode.*redacted.*redaction\.enabled/);
  });
});

// ── receipts.content_mode=redacted ───────────────────────────────────

describe("YAML receipts.content_mode=redacted", () => {
  it("alone: protects BOTH actual call fields; persisted/exported carry markers only; trusted", async () => {
    const { configPath, dbPath, publicKey } = writeGatewayYaml({
      receipts: { content_mode: "redacted" },
      authorityBoundaries: SUPPRESS_SLOW,
    });
    const sink = new LocalSQLiteSink(dbPath);
    const client = await startFromYaml(configPath, sink);

    await client.listTools();
    const response = await client.callTool({ name: "echo_echo", arguments: { text: SAMPLE_TEXT } });

    // Raw semantics for the agent and downstream.
    const returned = downstreamContent(response);
    expect(returned).toEqual([{ type: "text", text: SAMPLE_TEXT }]);

    const all = persisted(sink);
    expectNoSample(all, dbPath);

    const [call] = callReceipts(all);
    expect((call.inputs as R).tool).toBe("echo");
    expect((call.inputs as R).args).toEqual(marker({ text: SAMPLE_TEXT }));
    expect((call.outputs as R).content).toEqual(marker(returned));
    expect(call.content_mode).toBe("redacted");
    expect(call.content_mode_source).toBe("local_config");
    expect(call.redacted_fields).toEqual(["inputs.args", "outputs.content"]);
    expectRehashable(call, "redacted call");
    expectTrustedBoth(call, publicKey, "redacted call");

    // Startup manifest: documented name treatment.
    const manifest = onlyEvent(all, "session_manifest");
    expect(manifest.content_mode).toBe("redacted");
    const surface = (((manifest.extensions as R)["com.sanna.manifest"] as R).surfaces as R).mcp as R;
    expect(surface.tools_delivered).toEqual(["<redacted>", "<redacted>"]);
    expect(surface.tools_suppressed).toEqual(["<redacted>"]);
    expect(surface.suppression_reasons).toBeUndefined();
    expect(surface.aggregate_suppression_reasons).toEqual(["cannot_execute"]);
    for (const name of ["echo", "fail", "slow"]) {
      expect(exportReceipt((manifest.extensions as R)["com.sanna.manifest"])).not.toContain(`"${name}"`);
    }
    expectRehashable(manifest, "redacted manifest");
    expectTrustedBoth(manifest, publicKey, "redacted manifest");
  }, 30_000);

  it("alone, halt path: both selected fields are markers (null result included); trusted", async () => {
    const { configPath, dbPath, publicKey } = writeGatewayYaml({
      receipts: { content_mode: "redacted" },
    });
    const sink = new LocalSQLiteSink(dbPath);
    const client = await startFromYaml(configPath, sink);

    await client.callTool({ name: "echo_fail", arguments: { text: SAMPLE_TEXT } });

    const all = persisted(sink);
    expectNoSample(all, dbPath);
    const [call] = callReceipts(all);
    expect((call.enforcement as R).action).toBe("halted");
    expect((call.inputs as R).args).toEqual(marker({ text: SAMPLE_TEXT }));
    expect((call.outputs as R).content).toEqual(marker(null));
    expect(call.content_mode).toBe("redacted");
    expect(call.redacted_fields).toEqual(["inputs.args", "outputs.content"]);
    expectRehashable(call, "redacted halt");
    expectTrustedBoth(call, publicKey, "redacted halt");
  }, 30_000);

  it("with explicit selective redaction.fields=[arguments]: only inputs.args is marked", async () => {
    const { configPath, publicKey } = writeGatewayYaml({
      receipts: { content_mode: "redacted" },
      redaction: { enabled: true, fields: ["arguments"] },
    });
    const sink = new LiveRefSink();
    const client = await startFromYaml(configPath, sink);

    const response = await client.callTool({ name: "echo_echo", arguments: { text: SAMPLE_TEXT } });
    const returned = downstreamContent(response);

    const [call] = callReceipts(sink.receipts as unknown as R[]);
    const exported = JSON.parse(exportReceipt(call)) as R;
    expect((exported.inputs as R).args).toEqual(marker({ text: SAMPLE_TEXT }));
    expect((exported.outputs as R).content).toEqual(returned);
    expect(exported.content_mode).toBe("redacted");
    expect(exported.redacted_fields).toEqual(["inputs.args"]);
    expectRehashable(exported, "selective");
    expectTrusted(exported, publicKey, "selective export");
  }, 30_000);
});

// ── receipts.content_mode=hashes_only ────────────────────────────────

describe("YAML receipts.content_mode=hashes_only", () => {
  it("alone: call inputs/outputs stripped; honest original digests; fingerprint + Ed25519 verify; omission diagnostic", async () => {
    const { configPath, dbPath, publicKey } = writeGatewayYaml({
      receipts: { content_mode: "hashes_only" },
      authorityBoundaries: SUPPRESS_SLOW,
    });
    const sink = new LocalSQLiteSink(dbPath);
    const client = await startFromYaml(configPath, sink);

    await client.listTools();
    const response = await client.callTool({ name: "echo_echo", arguments: { text: SAMPLE_TEXT } });
    const returned = downstreamContent(response);
    expect(returned).toEqual([{ type: "text", text: SAMPLE_TEXT }]);

    const all = persisted(sink);
    expectNoSample(all, dbPath);

    const [call] = callReceipts(all);
    expect(call.content_mode).toBe("hashes_only");
    expect(call.content_mode_source).toBe("local_config");
    expect(call.inputs).toEqual({});
    expect(call.outputs).toEqual({});
    expect("redacted_fields" in call).toBe(false);

    // Honest digests of the ORIGINAL call content (auditor with the original
    // can confirm), not of the empty containers.
    expect(call.context_hash).toBe(hashObj({ tool: "echo", args: { text: SAMPLE_TEXT } }));
    expect(call.output_hash).toBe(hashObj({ content: returned }));
    expect(call.context_hash).not.toBe(hashObj({}));

    // Signed in-receipt declaration of the omission.
    const gwExt = (call.extensions as R)["com.sanna.gateway"] as R;
    expect(gwExt.content_omission).toEqual({
      content_mode: "hashes_only",
      omitted_paths: ["inputs", "outputs"],
      retained_digests: ["context_hash", "output_hash"],
      independently_rehashable: false,
    });

    const result = expectTrustedBoth(call, publicKey, "hashes_only call");
    expect(result.warnings.some((w) => w.includes("HASHES_ONLY_CONTENT_OMITTED"))).toBe(true);

    // Startup manifest: documented hashed-name treatment, normal rehash.
    const manifest = onlyEvent(all, "session_manifest");
    expect(manifest.content_mode).toBe("hashes_only");
    const surface = (((manifest.extensions as R)["com.sanna.manifest"] as R).surfaces as R).mcp as R;
    const HEX = /^[0-9a-f]{64}$/;
    for (const v of [...(surface.tools_delivered as string[]), ...(surface.tools_suppressed as string[])]) {
      expect(v).toMatch(HEX);
    }
    for (const k of Object.keys(surface.suppression_reasons as R)) expect(k).toMatch(HEX);
    expectRehashable(manifest, "hashes_only manifest");
    expectTrustedBoth(manifest, publicKey, "hashes_only manifest");
  }, 30_000);

  it("alone, halt path: stripped with honest digest of the null result", async () => {
    const { configPath, dbPath, publicKey } = writeGatewayYaml({
      receipts: { content_mode: "hashes_only" },
    });
    const sink = new LocalSQLiteSink(dbPath);
    const client = await startFromYaml(configPath, sink);

    await client.callTool({ name: "echo_fail", arguments: { text: SAMPLE_TEXT } });

    const all = persisted(sink);
    expectNoSample(all, dbPath);
    const [call] = callReceipts(all);
    expect(call.inputs).toEqual({});
    expect(call.outputs).toEqual({});
    expect(call.context_hash).toBe(hashObj({ tool: "fail", args: { text: SAMPLE_TEXT } }));
    expect(call.output_hash).toBe(hashObj({ content: null }));
    expectTrustedBoth(call, publicKey, "hashes_only halt");
  }, 30_000);

  it("takes precedence over selective redaction.fields (stricter mode is never weakened)", async () => {
    const { configPath, dbPath, publicKey } = writeGatewayYaml({
      receipts: { content_mode: "hashes_only" },
      redaction: { enabled: true, fields: ["arguments"] },
    });
    const sink = new LocalSQLiteSink(dbPath);
    const client = await startFromYaml(configPath, sink);

    await client.callTool({ name: "echo_echo", arguments: { text: SAMPLE_TEXT } });

    const all = persisted(sink);
    expectNoSample(all, dbPath);
    const [call] = callReceipts(all);
    expect(call.content_mode).toBe("hashes_only");
    expect(call.inputs).toEqual({});
    expect(call.outputs).toEqual({});
    expectTrustedBoth(call, publicKey, "hashes_only over selective");
  }, 30_000);
});

// ── invocation_anomaly: protected name must not leak via inputs.query ─

describe("invocation_anomaly metadata under a selected privacy mode", () => {
  it.each([
    ["redacted", (q: string) => expect(q).toBe("tools/call name=<redacted>")],
    ["hashes_only", (q: string) => expect(q).toMatch(/^tools\/call name=[0-9a-f]{64}$/)],
  ] as const)("content_mode=%s: inputs.query carries the treated name, not cleartext", async (mode, check) => {
    const { configPath, dbPath, publicKey } = writeGatewayYaml({
      receipts: { content_mode: mode },
      authorityBoundaries: SUPPRESS_ECHO,
    });
    const sink = new LocalSQLiteSink(dbPath);
    const client = await startFromYaml(configPath, sink);

    await client.listTools();
    await client.callTool({ name: "echo_echo", arguments: { text: SAMPLE_TEXT } });

    const all = persisted(sink);
    const anomaly = onlyEvent(all, "invocation_anomaly");
    const query = (anomaly.inputs as R).query as string;
    check(query);
    const attempted = ((anomaly.extensions as R)["com.sanna.anomaly"] as R).attempted_tool;
    expect(query).toBe(`tools/call name=${attempted}`);
    expect(exportReceipt(anomaly)).not.toContain("echo_echo");
    expectNoSample([anomaly]);
    expectRehashable(anomaly, `${mode} anomaly`);
    expectTrustedBoth(anomaly, publicKey, `${mode} anomaly`);

    // Parent link: resolves to the persisted session_manifest in the set.
    const manifest = onlyEvent(all, "session_manifest");
    expect(anomaly.parent_receipts).toEqual([manifest.full_fingerprint]);
    expectReceiptSetTrusted([manifest, anomaly], publicKey, `${mode} manifest+anomaly`);
  }, 30_000);

  it("no privacy mode: inputs.query keeps the raw attempted name (raw semantics)", async () => {
    const { configPath, dbPath } = writeGatewayYaml({ authorityBoundaries: SUPPRESS_ECHO });
    const sink = new LocalSQLiteSink(dbPath);
    const client = await startFromYaml(configPath, sink);

    await client.listTools();
    await client.callTool({ name: "echo_echo", arguments: { text: SAMPLE_TEXT } });

    const anomaly = onlyEvent(persisted(sink), "invocation_anomaly");
    expect((anomaly.inputs as R).query).toBe("tools/call name=echo_echo");
  }, 30_000);
});

// ── redaction.* alone (no content_mode) ──────────────────────────────

describe("YAML redaction alone (call redaction without content_mode)", () => {
  it("default fields: both call fields marked; manifest names untouched", async () => {
    const { configPath, dbPath, publicKey } = writeGatewayYaml({
      redaction: { enabled: true },
      authorityBoundaries: SUPPRESS_SLOW,
    });
    const sink = new LocalSQLiteSink(dbPath);
    const client = await startFromYaml(configPath, sink);

    await client.listTools();
    const response = await client.callTool({ name: "echo_echo", arguments: { text: SAMPLE_TEXT } });
    const returned = downstreamContent(response);

    const all = persisted(sink);
    expectNoSample(all, dbPath);
    const [call] = callReceipts(all);
    expect((call.inputs as R).args).toEqual(marker({ text: SAMPLE_TEXT }));
    expect((call.outputs as R).content).toEqual(marker(returned));
    expect(call.content_mode).toBe("redacted");
    expect(call.redacted_fields).toEqual(["inputs.args", "outputs.content"]);
    expectRehashable(call, "redaction-alone call");
    expectTrustedBoth(call, publicKey, "redaction-alone call");

    const manifest = onlyEvent(all, "session_manifest");
    expect("content_mode" in manifest).toBe(false);
    const surface = (((manifest.extensions as R)["com.sanna.manifest"] as R).surfaces as R).mcp as R;
    expect(surface.tools_delivered).toEqual(["echo", "fail"]);
    expect(surface.tools_suppressed).toEqual(["slow"]);
    expectTrustedBoth(manifest, publicKey, "full manifest");
  }, 30_000);

  it("fields=[result_text]: content marked, args raw", async () => {
    const { configPath, publicKey } = writeGatewayYaml({
      redaction: { enabled: true, fields: ["result_text"] },
    });
    const sink = new LiveRefSink();
    const client = await startFromYaml(configPath, sink);

    const response = await client.callTool({ name: "echo_echo", arguments: { text: SAMPLE_TEXT } });
    const returned = downstreamContent(response);

    const [call] = callReceipts(sink.receipts as unknown as R[]);
    const exported = JSON.parse(exportReceipt(call)) as R;
    expect((exported.inputs as R).args).toEqual({ text: SAMPLE_TEXT });
    expect((exported.outputs as R).content).toEqual(marker(returned));
    expect(exported.redacted_fields).toEqual(["outputs.content"]);
    expectRehashable(exported, "result_text-only");
    expectTrusted(exported, publicKey, "result_text-only export");
  }, 30_000);

  it("injection guard: agent-supplied marker-shaped args are re-redacted, never trusted", async () => {
    const { configPath, dbPath, publicKey } = writeGatewayYaml({
      redaction: { enabled: true, fields: ["arguments"] },
    });
    const sink = new LocalSQLiteSink(dbPath);
    const client = await startFromYaml(configPath, sink);

    const forged = { __redacted__: true, original_hash: "a".repeat(64) };
    await client.callTool({ name: "echo_echo", arguments: forged });

    const [call] = callReceipts(persisted(sink));
    const args = (call.inputs as R).args as R;
    expect(args).toEqual(marker(forged));
    expect(args.original_hash).not.toBe(forged.original_hash);
    expectTrustedBoth(call, publicKey, "injection guard");
  }, 30_000);
});

// ── No privacy mode: raw semantics ───────────────────────────────────

describe("no privacy mode selected", () => {
  it.each([
    ["omitted", {}],
    ["content_mode=full", { receipts: { content_mode: "full" } }],
    ["redaction.enabled=false", { redaction: { enabled: false } }],
  ] as const)("%s: raw content, no redaction label, no post-signing mutation", async (_label, opts) => {
    const { configPath, publicKey } = writeGatewayYaml(opts as Parameters<typeof writeGatewayYaml>[0]);
    const sink = new LiveRefSink();
    const client = await startFromYaml(configPath, sink);

    const response = await client.callTool({ name: "echo_echo", arguments: { text: SAMPLE_TEXT } });
    const returned = downstreamContent(response);

    const [call] = callReceipts(sink.receipts as unknown as R[]);
    // Serialized AFTER the gateway appended its summary to the live result.
    const exported = JSON.parse(exportReceipt(call)) as R;
    expect((exported.inputs as R).args).toEqual({ text: SAMPLE_TEXT });
    expect((exported.outputs as R).content).toEqual(returned);
    expect("redacted_fields" in exported).toBe(false);
    const cm = (opts as { receipts?: { content_mode?: string } }).receipts?.content_mode;
    if (cm) expect(exported.content_mode).toBe(cm);
    else expect("content_mode" in exported).toBe(false);
    expectRehashable(exported, "raw");
    expectTrusted(exported, publicKey, "raw export");
  }, 30_000);
});

// ── Cross-SDK privacy evidence row: actual startup manifest ──────────

describe("startup session_manifest evidence row (actual gateway, full signed verdict)", () => {
  const SHA = (name: string) => sha256Hex(name);

  it.each([
    ["omitted", undefined],
    ["full", "full"],
    ["redacted", "redacted"],
    ["hashes_only", "hashes_only"],
  ] as const)(
    "content_mode %s: authentic schema-valid constitution_ref, names treated per configured mode, manifest/call/anomaly verdicts valid",
    async (_label, mode) => {
      const setup = writeGatewayYaml({
        receipts: mode ? { content_mode: mode } : undefined,
        authorityBoundaries: SUPPRESS_ECHO,
      });
      const sink = new LocalSQLiteSink(setup.dbPath);
      const client = await startFromYaml(setup.configPath, sink);

      await client.listTools();
      await client.callTool({ name: "echo_echo", arguments: { text: SAMPLE_TEXT } }); // suppressed -> anomaly
      await client.callTool({ name: "echo_slow", arguments: { delay_ms: 1 } }); // allowed call

      const all = persisted(sink);
      expectNoSample(all, setup.dbPath);
      const manifest = onlyEvent(all, "session_manifest");
      const anomaly = onlyEvent(all, "invocation_anomaly");
      const calls = callReceipts(all);
      expect(calls).toHaveLength(1);
      const call = calls[0];

      // 1. Authentic policy reference: exactly the policy_hash the signed
      //    constitution carries (independently checked against the author
      //    key here), with the startup verification outcome.
      const constitution = loadConstitution(setup.constitutionPath);
      expect(verifyConstitutionSignature(constitution, setup.authorPublicKey)).toBe(true);
      expect(constitution.policy_hash).toMatch(/^[a-f0-9]{64}$/);
      expect(constitution.identity.agent_name).toBe("privacy-test-agent");
      const sig = constitution.provenance.signature!;
      const expectedRef = {
        document_id: `privacy-test-agent/${constitution.schema_version}`,
        policy_hash: constitution.policy_hash,
        signature: sig.value,
        key_id: getKeyId(setup.authorPublicKey),
        signed_by: "privacy-test-author",
        signed_at: sig.signed_at,
        scheme: "constitution_sig_v2",
        signature_verified: true,
      };
      expect(sig.value).toBeTruthy();
      expect(expectedRef.key_id).not.toBe(getKeyId(setup.publicKey));
      for (const r of [manifest, call, anomaly]) {
        expect(r.constitution_ref, String(r.event_type ?? "call")).toEqual(expectedRef);
      }

      // 2. Schema-compliant against the COMPLETE receipt schema (persisted + exported).
      expectFullSchemaValid(manifest, `${_label} manifest (persisted)`);
      expectFullSchemaValid(JSON.parse(exportReceipt(manifest)) as R, `${_label} manifest (exported)`);

      // 3. Truly matches the configured content mode: declared label and the
      //    actual name treatment on the surface (independent SHA-256 oracle).
      for (const r of [manifest, anomaly, call]) {
        if (mode) {
          expect(r.content_mode).toBe(mode);
          expect(r.content_mode_source).toBe("local_config");
        } else {
          expect("content_mode" in r).toBe(false);
          expect("content_mode_source" in r).toBe(false);
        }
      }
      const surfaces = ((manifest.extensions as R)["com.sanna.manifest"] as R).surfaces as R;
      expect(Object.keys(surfaces)).toEqual(["mcp"]);
      const mcp = surfaces.mcp as R;
      const delivered = mcp.tools_delivered as string[];
      expect(delivered.length).toBeGreaterThan(0);
      expect(delivered).toEqual([...delivered].sort());
      if (mode === "redacted") {
        expect(Object.keys(mcp).sort()).toEqual([
          "aggregate_suppression_reasons",
          "tools_delivered",
          "tools_suppressed",
        ]);
        expect(mcp.tools_suppressed).toEqual(["<redacted>"]);
        expect(mcp.aggregate_suppression_reasons).toEqual(["cannot_execute"]);
        for (const v of delivered) expect(v).toBe("<redacted>");
      } else if (mode === "hashes_only") {
        expect(Object.keys(mcp).sort()).toEqual(["suppression_reasons", "tools_delivered", "tools_suppressed"]);
        expect(mcp.tools_suppressed).toEqual([SHA("echo")]);
        expect(mcp.suppression_reasons).toEqual({ [SHA("echo")]: "cannot_execute" });
        expect(delivered).toContain(SHA("slow"));
        expect(delivered).not.toContain(SHA("echo"));
        for (const v of delivered) expect(v).toMatch(/^[0-9a-f]{64}$/);
      } else {
        expect(Object.keys(mcp).sort()).toEqual(["suppression_reasons", "tools_delivered", "tools_suppressed"]);
        expect(mcp.tools_suppressed).toEqual(["echo"]);
        expect(mcp.suppression_reasons).toEqual({ echo: "cannot_execute" });
        expect(delivered).toContain("slow");
        expect(delivered).not.toContain("echo");
      }
      if (mode === "redacted" || mode === "hashes_only") {
        for (const name of ["echo", "fail", "slow"]) {
          expect(exportReceipt(manifest.extensions)).not.toContain(`"${name}"`);
        }
      }

      // 4. Full signed verdicts: individually, then as a receipt set (the
      //    anomaly's parent link must resolve to this manifest).
      const manifestResult = expectTrustedBoth(manifest, setup.publicKey, `${_label} manifest`);
      expect(
        manifestResult.checks.find((c) => c.name === "manifest_constitution_ref_present")?.status,
      ).toBe("PASS");
      expectTrustedBoth(call, setup.publicKey, `${_label} call`);
      expectTrustedBoth(anomaly, setup.publicKey, `${_label} anomaly`);
      expect(anomaly.parent_receipts).toEqual([manifest.full_fingerprint]);
      const set = expectReceiptSetTrusted([manifest, anomaly, call], setup.publicKey, _label);
      expect(
        set[anomaly.receipt_id as string].checks.find(
          (c) => c.name === "anomaly_parent_receipts_resolves_to_session_manifest",
        )?.status,
      ).toBe("PASS");
    },
    30_000,
  );

  it("negative control: the full verdict rejects a re-signed manifest without constitution_ref (old oracle did not)", async () => {
    const setup = writeGatewayYaml({ receipts: { content_mode: "redacted" } });
    const sink = new LiveRefSink();
    const client = await startFromYaml(setup.configPath, sink);
    await client.listTools();

    const manifest = JSON.parse(exportReceipt(onlyEvent(sink.receipts as unknown as R[], "session_manifest"))) as R;
    expect(verifyReceipt(manifest, setup.publicKey).valid).toBe(true);

    // The pre-fix manifest shape: no constitution_ref, but fingerprints and
    // signature fully intact. The old filtered oracle passed it; the full
    // verdict must not.
    const unbound = structuredClone(manifest);
    delete unbound.constitution_ref;
    delete unbound.receipt_signature;
    const fps = computeFingerprints(unbound);
    unbound.receipt_fingerprint = fps.receipt_fingerprint;
    unbound.full_fingerprint = fps.full_fingerprint;
    signReceipt(unbound, loadPrivateKey(join(tmpDir, "private.pem")), "privacy-test-agent");

    const result = verifyReceipt(unbound, setup.publicKey);
    const oldOracleErrors = result.errors.filter((e) =>
      /signature|fingerprint|hash mismatch|REDACTION_CLAIM_WITHOUT_MARKER|HASHES_ONLY_/i.test(e),
    );
    expect(oldOracleErrors).toEqual([]);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => /constitution_ref\.policy_hash/.test(e))).toBe(true);
  }, 30_000);
});

// ── constitution_ref on every gateway receipt (core helper reuse) ────

describe("constitution_ref on actual gateway call / manifest / anomaly receipts", () => {
  /** One session: suppressed call (anomaly) + allowed call, all persisted. */
  async function recordSession(setup: Setup) {
    const sink = new LocalSQLiteSink(setup.dbPath);
    const client = await startFromYaml(setup.configPath, sink);
    await client.listTools();
    await client.callTool({ name: "echo_echo", arguments: { text: SAMPLE_TEXT } }); // suppressed -> anomaly
    await client.callTool({ name: "echo_slow", arguments: { delay_ms: 1 } }); // allowed call
    const all = persisted(sink);
    const calls = callReceipts(all);
    expect(calls).toHaveLength(1);
    const receipts = {
      manifest: onlyEvent(all, "session_manifest"),
      anomaly: onlyEvent(all, "invocation_anomaly"),
      call: calls[0],
    };
    // Every record: schema-valid and fully trusted under the RECEIPT key.
    for (const [label, r] of Object.entries(receipts)) {
      expectFullSchemaValid(r, label);
      expectTrustedBoth(r, setup.publicKey, label);
    }
    expectReceiptSetTrusted(Object.values(receipts), setup.publicKey, "session");
    return receipts;
  }

  it.each([
    ["author key configured: verified", "author", "enforced", true, "verified"],
    // Enforced mode requires a trusted author key, so "not checked" is only
    // reachable in an explicit development mode.
    ["no author key configured (advisory): not checked", "none", "advisory", null, "mismatched"],
    ["unrelated author key configured (advisory): verification failed", "other", "advisory", false, "mismatched"],
  ] as const)(
    "signed constitution, %s",
    async (_label, configuredAuthorKey, mode, expectedVerified, expectedLinkage) => {
      const setup = writeGatewayYaml({ authorityBoundaries: SUPPRESS_ECHO, configuredAuthorKey, mode });
      // Constitution author and receipt signer are distinct keys.
      expect(getKeyId(setup.authorPublicKey)).not.toBe(getKeyId(setup.publicKey));
      const records = await recordSession(setup);

      const constitution = loadConstitution(setup.constitutionPath);
      expect(verifyConstitutionSignature(constitution, setup.authorPublicKey)).toBe(true);
      const sig = constitution.provenance.signature!;
      // The stored, author-signed policy_hash is carried verbatim.
      const expectedRef = {
        document_id: `privacy-test-agent/${constitution.schema_version}`,
        policy_hash: constitution.policy_hash,
        signature: sig.value,
        key_id: getKeyId(setup.authorPublicKey),
        signed_by: "privacy-test-author",
        signed_at: sig.signed_at,
        scheme: "constitution_sig_v2",
        signature_verified: expectedVerified,
      };
      for (const [label, r] of Object.entries(records)) {
        expect(r.constitution_ref, label).toEqual(expectedRef);
        // Independent linkage oracle: real author key + real receipt key.
        const linkage = verifyReceiptRevisionLinkage(r, constitution, setup.authorPublicKey, setup.publicKey);
        expect(linkage.receipt_signature_verified, label).toBe(true);
        expect(linkage.verdict, `${label}: ${linkage.errors.join("; ")}`).toBe(expectedLinkage);
      }
    },
    30_000,
  );

  it("unsigned constitution (explicit advisory, no author key): computed policy_hash, no_signature, no authorship claimed", async () => {
    const setup = writeGatewayYaml({
      authorityBoundaries: SUPPRESS_ECHO,
      unsigned: true,
      configuredAuthorKey: "none",
      mode: "advisory",
    });
    const records = await recordSession(setup);

    const constitution = loadConstitution(setup.constitutionPath);
    expect(constitution.provenance.signature ?? null).toBeNull();
    expect(constitution.policy_hash ?? null).toBeNull();
    const policyHash = computeConstitutionHash(constitution);
    expect(policyHash).toMatch(/^[a-f0-9]{16}([a-f0-9]{48})?$/);

    for (const [label, r] of Object.entries(records)) {
      expect(r.constitution_ref, label).toEqual({
        document_id: `privacy-test-agent/${constitution.schema_version}`,
        policy_hash: policyHash,
        signature_verified: "no_signature",
      });
      const linkage = verifyReceiptRevisionLinkage(r, constitution, setup.authorPublicKey, setup.publicKey);
      expect(linkage.linked, label).toBe(false);
    }
  }, 30_000);
});

// ── Redaction marker original_hash: Python json.dumps parity ─────────

describe("redaction markers hash the exact Python json.dumps(sort_keys=True) serialization", () => {
  const vectors = (
    JSON.parse(
      readFileSync(
        resolve(import.meta.dirname, "../../core/tests/fixtures/python-json-dumps-vectors.json"),
        "utf-8",
      ),
    ) as { vectors: Array<{ vector_id: string; input: unknown; expected_python_json: string }> }
  ).vectors;

  it.each(vectors.map((v) => [v.vector_id, v] as const))(
    "buildGatewayReceiptContent marker for %s = sha256(CPython output)",
    (_id, v) => {
      const isArray = Array.isArray(v.input);
      const built = buildGatewayReceiptContent(
        "tool",
        isArray ? {} : (v.input as Record<string, unknown>),
        isArray ? (v.input as unknown[]) : null,
        { kind: "markers", fields: ["arguments", "result_text"] },
      );
      const markerValue = isArray ? built.outputs.content : built.inputs.args;
      expect(markerValue).toEqual({ __redacted__: true, original_hash: sha256Hex(v.expected_python_json) });
    },
  );

  it("actual gateway call: Unicode argument keys in code-point order (U+E123 before U+10400)", async () => {
    const { configPath, dbPath, publicKey } = writeGatewayYaml({ receipts: { content_mode: "redacted" } });
    const sink = new LocalSQLiteSink(dbPath);
    const client = await startFromYaml(configPath, sink);

    // Integer only: fractional arguments are rejected earlier by the
    // canonical input_hash (spec 3.2), independent of marker serialization.
    await client.callTool({
      name: "echo_echo",
      arguments: { text: SAMPLE_TEXT, "\u{10400}": "deseret", "": "private-use", n: 7 },
    });

    const all = persisted(sink);
    expectNoSample(all, dbPath);
    const [call] = callReceipts(all);
    // CPython: json.dumps({"text": SAMPLE_TEXT, "\U00010400": "deseret",
    //                      "": "private-use", "n": 7}, sort_keys=True)
    const python =
      '{"n": 7, "text": "' +
      SAMPLE_TEXT +
      '", "\\ue123": "private-use", "\\ud801\\udc00": "deseret"}';
    expect((call.inputs as R).args).toEqual({ __redacted__: true, original_hash: sha256Hex(python) });
    expect(call.redacted_fields).toEqual(["inputs.args", "outputs.content"]);
    expectRehashable(call, "unicode redacted call");
    expectTrustedBoth(call, publicKey, "unicode redacted call");
  }, 30_000);
});

// ── Anomaly parent link when the primary manifest is never emitted ───

/** Throws synchronously on the first session_manifest (benign sink outage). */
class FailFirstManifestSink implements ReceiptSink {
  readonly receipts: R[] = [];
  private failed = false;
  store(receipt: Receipt): Promise<SinkResult> {
    if (!this.failed && (receipt as unknown as R).event_type === "session_manifest") {
      this.failed = true;
      throw new Error("test sink unavailable");
    }
    this.receipts.push(receipt as unknown as R);
    return Promise.resolve({ success: true });
  }
}

describe("invocation_anomaly parent link after a manifest emission failure", () => {
  it("anomaly chains to the FAIL session_manifest actually stored; the receipt-set verdict resolves it", async () => {
    const { configPath, publicKey } = writeGatewayYaml({ authorityBoundaries: SUPPRESS_ECHO });
    const sink = new FailFirstManifestSink();
    const client = await startFromYaml(configPath, sink);

    // Fail-closed behavior is unchanged.
    expect((await client.listTools()).tools).toEqual([]);
    await client.callTool({ name: "echo_echo", arguments: { text: SAMPLE_TEXT } });

    const stored = onlyEvent(sink.receipts, "session_manifest");
    expect(stored.status).toBe("FAIL");
    const anomaly = onlyEvent(sink.receipts, "invocation_anomaly");
    expect(anomaly.parent_receipts).toEqual([stored.full_fingerprint]);

    const results = verifyReceiptSet([stored, anomaly], publicKey);
    const verdict = results[anomaly.receipt_id as string];
    expect(verdict.errors).toEqual([]);
    expect(verdict.valid).toBe(true);
    expect(
      verdict.checks.find((c) => c.name === "anomaly_parent_receipts_resolves_to_session_manifest")?.status,
    ).toBe("PASS");
  }, 30_000);
});

// ── Exact validation of requested privacy settings (finding 5) ───────

/**
 * Invalid redaction blocks shared by the YAML and programmatic suites. Every
 * one of these was previously accepted by at least one entry point (YAML
 * dropped unknown entries / coerced enabled; programmatic skipped checks).
 */
const INVALID_REDACTION: Array<[string, unknown, RegExp]> = [
  ["fields mixing a valid and an unknown entry", { enabled: true, fields: ["arguments", "argument"] }, /redaction\.fields\[1\]/],
  ["fields with only an unknown entry", { enabled: true, fields: ["args"] }, /redaction\.fields\[0\]/],
  ["fields with a wrong-case entry", { enabled: true, fields: ["result_text", "Arguments"] }, /redaction\.fields\[1\]/],
  ["fields with a padded entry", { enabled: true, fields: ["arguments "] }, /redaction\.fields\[0\]/],
  ["fields with a number entry", { enabled: true, fields: ["arguments", 1] }, /redaction\.fields\[1\]/],
  ["fields with a null entry", { enabled: true, fields: [null] }, /redaction\.fields\[0\]/],
  ["fields with a nested list entry", { enabled: true, fields: [["arguments"]] }, /redaction\.fields\[0\]/],
  ["fields as a bare string", { enabled: true, fields: "arguments" }, /redaction\.fields/],
  ["fields as a mapping", { enabled: true, fields: { arguments: true } }, /redaction\.fields/],
  ["enabled as the string 'true'", { enabled: "true", fields: ["arguments"] }, /redaction\.enabled/],
  ["enabled as the string 'no'", { enabled: "no" }, /redaction\.enabled/],
  ["enabled as a number", { enabled: 1 }, /redaction\.enabled/],
  ["mode as a number", { enabled: true, mode: 5 }, /redaction\.mode/],
  ["mode reserved for future use", { enabled: true, mode: "pattern_redact" }, /redaction\.mode/],
  ["block as a boolean", true, /Invalid redaction/],
  ["block as a list", ["arguments", "result_text"], /Invalid redaction/],
  ["block as a string", "enabled", /Invalid redaction/],
];

const INVALID_CONTENT_MODES: unknown[] = ["redact", "REDACTED", "", " redacted", 5, true, ["redacted"], { mode: "redacted" }];

/** Writes constitution + signing key; returns a programmatic (non-YAML) config. */
function programmaticConfig(
  extra: Record<string, unknown> = {},
  downstreams?: DownstreamConfig[],
): { config: GatewayConfig; dbPath: string; publicKey: KeyObject } {
  const { dbPath, publicKey } = writeGatewayYaml({});
  const config = {
    listen: { transport: "stdio" },
    constitution: {
      path: join(tmpDir, "constitution.yaml"),
      public_key_path: join(tmpDir, "author-public.pem"),
      signing_key_path: join(tmpDir, "private.pem"),
    },
    enforcement: { mode: "enforced", default_policy: "allow" },
    downstreams: downstreams ?? [
      { name: "echo", command: ECHO_COMMAND, args: ECHO_ARGS, policy_overrides: { fail: "deny" } },
    ],
    ...extra,
  } as unknown as GatewayConfig;
  return { config, dbPath, publicKey };
}

/** A downstream whose only effect is to create a file when it is spawned. */
function sentinelDownstream(): { downstream: DownstreamConfig; spawnedFile: string } {
  const spawnedFile = join(tmpDir, "downstream-spawned.txt");
  return {
    spawnedFile,
    downstream: {
      name: "sentinel",
      command: process.execPath,
      args: ["-e", `require("node:fs").writeFileSync(${JSON.stringify(spawnedFile)}, "spawned")`],
    },
  };
}

describe("privacy validation: YAML entry point (loadGatewayConfig)", () => {
  it.each(INVALID_REDACTION)("rejects redaction %s", (_label, redaction, message) => {
    const { configPath } = writeGatewayYaml({ redaction });
    expect(() => loadGatewayConfig(configPath)).toThrow(GatewayConfigError);
    expect(() => loadGatewayConfig(configPath)).toThrow(message);
  });

  it("rejects a mixed fields list even when content_mode=redacted would otherwise apply", () => {
    const { configPath } = writeGatewayYaml({
      receipts: { content_mode: "redacted" },
      redaction: { enabled: true, fields: ["arguments", "result"] },
    });
    expect(() => loadGatewayConfig(configPath)).toThrow(GatewayConfigError);
    expect(() => loadGatewayConfig(configPath)).toThrow(/redaction\.fields\[1\]: "result"/);
  });

  it.each([[["redacted"]], ["redacted"], [true]])("rejects non-mapping receipts %j", (receipts) => {
    const { configPath } = writeGatewayYaml({ receipts });
    expect(() => loadGatewayConfig(configPath)).toThrow(GatewayConfigError);
    expect(() => loadGatewayConfig(configPath)).toThrow(/Invalid receipts/);
  });

  it("rejects an empty-string content_mode", () => {
    const { configPath } = writeGatewayYaml({ receipts: { content_mode: "" } });
    expect(() => loadGatewayConfig(configPath)).toThrow(/receipts\.content_mode/);
  });

  it.each([
    ["enabled only", { enabled: true }, { enabled: true, mode: "hash_only", fields: ["arguments", "result_text"] }],
    ["empty fields list", { enabled: true, fields: [] }, { enabled: true, mode: "hash_only", fields: ["arguments", "result_text"] }],
    ["null fields / null mode", { enabled: true, mode: null, fields: null }, { enabled: true, mode: "hash_only", fields: ["arguments", "result_text"] }],
    ["explicit order kept", { enabled: true, mode: "hash_only", fields: ["result_text", "arguments"] }, { enabled: true, mode: "hash_only", fields: ["result_text", "arguments"] }],
    ["single field", { enabled: true, fields: ["arguments"] }, { enabled: true, mode: "hash_only", fields: ["arguments"] }],
    ["empty mapping (disabled)", {}, { enabled: false, mode: "hash_only", fields: ["arguments", "result_text"] }],
    ["enabled: false", { enabled: false }, { enabled: false, mode: "hash_only", fields: ["arguments", "result_text"] }],
  ] as const)("keeps documented valid/default semantics: %s", (_label, redaction, expected) => {
    const { configPath } = writeGatewayYaml({ redaction });
    expect(loadGatewayConfig(configPath).redaction).toEqual(expected);
  });

  it("treats redaction: null as omitted", () => {
    const { configPath } = writeGatewayYaml({ redaction: null });
    expect(loadGatewayConfig(configPath).redaction).toBeUndefined();
  });
});

describe("privacy validation: programmatic SannaGateway", () => {
  it.each(INVALID_REDACTION)("constructor rejects redaction %s", (_label, redaction, message) => {
    const { config } = programmaticConfig({ redaction });
    expect(() => new SannaGateway(config)).toThrow(GatewayConfigError);
    expect(() => new SannaGateway(config)).toThrow(message);
    // The public validator applies the same rules.
    expect(() => validateGatewayConfig(config)).toThrow(message);
  });

  it.each([
    ["fields with an undefined entry", { enabled: true, fields: [undefined] }, /redaction\.fields\[0\]/],
    ["fields with a sparse hole", { enabled: true, fields: [, "arguments"] }, /redaction\.fields\[0\]/],
    ["fields as a Set", { enabled: true, fields: new Set(["arguments"]) }, /redaction\.fields/],
    ["fields as a substring-matching string", { enabled: true, fields: "arguments_and_result_text" }, /redaction\.fields/],
    ["enabled as a boxed Boolean", { enabled: new Boolean(true) }, /redaction\.enabled/],
  ] as const)("constructor rejects JS-only redaction value: %s", (_label, redaction, message) => {
    const { config } = programmaticConfig({ redaction });
    expect(() => new SannaGateway(config)).toThrow(GatewayConfigError);
    expect(() => new SannaGateway(config)).toThrow(message);
  });

  // Wrapped in 1-tuples so it.each does not spread array-valued cases.
  it.each([...INVALID_CONTENT_MODES, 5n].map((v) => [v]))("constructor rejects receipts.content_mode %s", (contentMode) => {
    const { config } = programmaticConfig({ receipts: { sign: true, content_mode: contentMode } });
    expect(() => new SannaGateway(config)).toThrow(GatewayConfigError);
    expect(() => new SannaGateway(config)).toThrow(/receipts\.content_mode/);
  });

  it("explicit receipts.content_mode: null is rejected (only undefined means omitted) with no side effects", () => {
    const { downstream, spawnedFile } = sentinelDownstream();
    const storePath = join(tmpDir, "legacy-store.db");
    const { config } = programmaticConfig(
      { receipts: { sign: true, store_path: storePath, content_mode: null } },
      [downstream],
    );
    expect(() => validateGatewayConfig(config)).toThrow(GatewayConfigError);
    expect(() => validateGatewayConfig(config)).toThrow(/receipts\.content_mode: null/);
    expect(() => new SannaGateway(config)).toThrow(/receipts\.content_mode: null/);
    expect(existsSync(storePath)).toBe(false);
    expect(existsSync(spawnedFile)).toBe(false);
  });

  it("constructor rejects a non-mapping receipts block", () => {
    const { config } = programmaticConfig({ receipts: ["redacted"] });
    expect(() => new SannaGateway(config)).toThrow(/Invalid receipts/);
  });

  it("constructor rejection has no side effects (no store file, no downstream spawn)", () => {
    const { downstream, spawnedFile } = sentinelDownstream();
    const storePath = join(tmpDir, "legacy-store.db");
    const { config } = programmaticConfig(
      {
        receipts: { sign: true, store_path: storePath },
        redaction: { enabled: true, fields: ["arguments", "bogus"] },
      },
      [downstream],
    );
    expect(() => new SannaGateway(config)).toThrow(GatewayConfigError);
    expect(existsSync(storePath)).toBe(false);
    expect(existsSync(spawnedFile)).toBe(false);
  });

  it.each([
    ["redaction.fields gains an unknown entry", (c: R) => { (c.redaction as R).fields = ["arguments", "bogus"]; }, /redaction\.fields\[1\]/],
    ["redaction.enabled becomes a string", (c: R) => { (c.redaction as R).enabled = "false"; }, /redaction\.enabled/],
    ["content_mode becomes unknown", (c: R) => { (c.receipts as R).content_mode = "redact"; }, /receipts\.content_mode/],
    ["content_mode becomes null", (c: R) => { (c.receipts as R).content_mode = null; }, /receipts\.content_mode: null/],
  ] as const)(
    "start() re-validates a config mutated after construction (%s) before any sink or downstream",
    async (_label, mutate, message) => {
      const { downstream, spawnedFile } = sentinelDownstream();
      const storePath = join(tmpDir, "legacy-store.db");
      const { config } = programmaticConfig(
        {
          receipts: { sign: true, store_path: storePath, content_mode: "redacted" },
          redaction: { enabled: true, fields: ["arguments"] },
        },
        [downstream],
      );
      const gw = new SannaGateway(config);
      mutate(config as unknown as R);
      await expect(gw.start()).rejects.toThrow(GatewayConfigError);
      await expect(gw.start()).rejects.toThrow(message);
      expect(existsSync(storePath)).toBe(false);
      expect(existsSync(spawnedFile)).toBe(false);
      expect(gw.getTools()).toEqual([]);
    },
  );

  it("control: the same valid config does build the store and spawn the downstream", async () => {
    const { downstream, spawnedFile } = sentinelDownstream();
    const storePath = join(tmpDir, "legacy-store.db");
    const { config } = programmaticConfig(
      {
        receipts: { sign: true, store_path: storePath, content_mode: "redacted" },
        redaction: { enabled: true, fields: ["arguments"] },
      },
      [downstream],
    );
    const gw = new SannaGateway(config);
    gateway = gw;
    await gw.start();
    expect(existsSync(storePath)).toBe(true);
    expect(existsSync(spawnedFile)).toBe(true);
  }, 30_000);

  it("exact selective request (content_mode=redacted, fields=[arguments]): real recorded call marks only inputs.args; trusted", async () => {
    const { config, dbPath, publicKey } = programmaticConfig({
      receipts: { sign: true, content_mode: "redacted" },
      redaction: { enabled: true, mode: "hash_only", fields: ["arguments"] },
    });
    const sink = new LocalSQLiteSink(dbPath);
    const client = await startGateway(config, sink);

    const response = await client.callTool({ name: "echo_echo", arguments: { text: SAMPLE_TEXT } });
    const returned = downstreamContent(response);
    expect(returned).toEqual([{ type: "text", text: SAMPLE_TEXT }]);

    const [call] = callReceipts(persisted(sink));
    expect((call.inputs as R).args).toEqual(marker({ text: SAMPLE_TEXT }));
    expect(exportReceipt(call.inputs)).not.toContain(SAMPLE_TEXT);
    expect((call.outputs as R).content).toEqual(returned);
    expect(call.content_mode).toBe("redacted");
    expect(call.content_mode_source).toBe("local_config");
    expect(call.redacted_fields).toEqual(["inputs.args"]);
    expectRehashable(call, "programmatic selective");
    expectTrustedBoth(call, publicKey, "programmatic selective");
  }, 30_000);

  it("plain-JS caller defaults (content_mode omitted, redaction { enabled: true } only): both fields marked; nothing persisted in cleartext", async () => {
    const { config, dbPath, publicKey } = programmaticConfig({
      receipts: { sign: true },
      redaction: { enabled: true },
    });
    const sink = new LocalSQLiteSink(dbPath);
    const client = await startGateway(config, sink);

    const response = await client.callTool({ name: "echo_echo", arguments: { text: SAMPLE_TEXT } });
    const returned = downstreamContent(response);
    expect(returned).toEqual([{ type: "text", text: SAMPLE_TEXT }]);

    const all = persisted(sink);
    expectNoSample(all, dbPath);
    const [call] = callReceipts(all);
    expect((call.inputs as R).args).toEqual(marker({ text: SAMPLE_TEXT }));
    expect((call.outputs as R).content).toEqual(marker(returned));
    expect(call.content_mode).toBe("redacted");
    expect(call.redacted_fields).toEqual(["inputs.args", "outputs.content"]);
    expectRehashable(call, "programmatic defaults");
    expectTrustedBoth(call, publicKey, "programmatic defaults");
  }, 30_000);

  it("plain-JS caller with no privacy settings (receipts/redaction null): raw semantics preserved", async () => {
    const { config, publicKey } = programmaticConfig({ receipts: null, redaction: null });
    const sink = new LiveRefSink();
    const client = await startGateway(config, sink);

    const response = await client.callTool({ name: "echo_echo", arguments: { text: SAMPLE_TEXT } });
    const returned = downstreamContent(response);

    const [call] = callReceipts(sink.receipts as unknown as R[]);
    const exported = JSON.parse(exportReceipt(call)) as R;
    expect((exported.inputs as R).args).toEqual({ text: SAMPLE_TEXT });
    expect((exported.outputs as R).content).toEqual(returned);
    expect("redacted_fields" in exported).toBe(false);
    expect("content_mode" in exported).toBe(false);
    expectTrusted(exported, publicKey, "programmatic raw");
  }, 30_000);
});
