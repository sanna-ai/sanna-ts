import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, rmSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import yaml from "js-yaml";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import {
  generateKeypair,
  exportPrivateKeyPem,
  exportPublicKeyPem,
  signConstitution,
  loadConstitution,
  saveConstitution,
  verifyConstitutionSignature,
  verifyReceiptRevisionLinkage,
  computeConstitutionRevision,
} from "@sanna-ai/core";
import type { Receipt, ReceiptSink, SinkResult, KeyObject } from "@sanna-ai/core";

import { SannaGateway } from "../src/gateway.js";
import type { GatewayConfig, DownstreamConfig } from "../src/config.js";
import { GatewayConfigError, loadGatewayConfig } from "../src/config.js";

const ECHO_SERVER = resolve(
  import.meta.dirname,
  "fixtures/echo-server.ts",
);

const ECHO_DOWNSTREAM: DownstreamConfig = {
  name: "echo",
  command: "npx",
  args: ["tsx", ECHO_SERVER],
};

let tmpDir: string;
let gateway: SannaGateway | null = null;

function makeConstitutionYaml(): string {
  return yaml.dump({
    schema_version: "1.0",
    identity: {
      agent_name: "test-agent",
      domain: "testing",
      description: "Test agent for signature tests",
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
      {
        id: "B001",
        description: "Allow all actions for testing",
        category: "scope",
        severity: "medium",
      },
    ],
    trust_tiers: {
      autonomous: [],
      requires_approval: [],
      prohibited: [],
    },
    halt_conditions: [],
    invariants: [],
    authority_boundaries: null,
    trusted_sources: null,
  });
}

class CaptureSink implements ReceiptSink {
  readonly receipts: Record<string, unknown>[] = [];
  async store(receipt: Receipt): Promise<SinkResult> {
    this.receipts.push(structuredClone(receipt) as unknown as Record<string, unknown>);
    return { success: true };
  }
}

/**
 * Constitution signed by an author key at the given version, plus the author
 * public key file and a distinct receipt-signing key, wired into a config.
 */
function writeFixture(version: 1 | 2): {
  config: GatewayConfig;
  authorPublicKey: KeyObject;
  receiptPublicKey: KeyObject;
} {
  const constitutionPath = join(tmpDir, "constitution.yaml");
  writeFileSync(constitutionPath, makeConstitutionYaml());
  const author = generateKeypair();
  saveConstitution(
    signConstitution(loadConstitution(constitutionPath), author.privateKey, "test-author", version),
    constitutionPath,
  );
  const authorPubPath = join(tmpDir, "author-public.pem");
  writeFileSync(authorPubPath, exportPublicKeyPem(author.publicKey));
  const receipt = generateKeypair();
  const receiptKeyPath = join(tmpDir, "receipt-private.pem");
  writeFileSync(receiptKeyPath, exportPrivateKeyPem(receipt.privateKey));
  return {
    config: {
      listen: { transport: "stdio" },
      constitution: {
        path: constitutionPath,
        public_key_path: authorPubPath,
        signing_key_path: receiptKeyPath,
      },
      enforcement: { mode: "enforced", default_policy: "allow" },
      downstreams: [ECHO_DOWNSTREAM],
    },
    authorPublicKey: author.publicKey,
    receiptPublicKey: receipt.publicKey,
  };
}

/** Start, list tools (session_manifest) and make one allowed call. */
async function runSession(config: GatewayConfig): Promise<Record<string, unknown>[]> {
  const sink = new CaptureSink();
  gateway = new SannaGateway(config, sink);
  await gateway.start();
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "sig-test-client", version: "0.1.0" });
  await gateway.getServer().connect(serverTransport);
  await client.connect(clientTransport);
  await client.listTools();
  await client.callTool({ name: "echo_echo", arguments: { text: "authenticated policy" } });
  expect(sink.receipts.some((r) => r.event_type === "session_manifest")).toBe(true);
  expect(sink.receipts.length).toBeGreaterThanOrEqual(2);
  return sink.receipts;
}

beforeEach(() => {
  tmpDir = mkdtempSync(join(tmpdir(), "sanna-gw-sig-test-"));
});

afterEach(async () => {
  if (gateway) {
    await gateway.stop();
    gateway = null;
  }
  rmSync(tmpDir, { recursive: true, force: true });
});

describe("Gateway constitution signature verification", () => {
  it("enforced mode throws on unsigned constitution", async () => {
    const constitutionPath = join(tmpDir, "constitution.yaml");
    writeFileSync(constitutionPath, makeConstitutionYaml());

    const { privateKey, publicKey } = generateKeypair();
    const pubKeyPath = join(tmpDir, "public.pem");
    writeFileSync(pubKeyPath, exportPublicKeyPem(publicKey));

    const config: GatewayConfig = {
      listen: { transport: "stdio" },
      constitution: {
        path: constitutionPath,
        public_key_path: pubKeyPath,
      },
      enforcement: {
        mode: "enforced",
        default_policy: "allow",
      },
      downstreams: [
        {
          name: "echo",
          command: "npx",
          args: ["tsx", ECHO_SERVER],
        },
      ],
    };

    gateway = new SannaGateway(config);
    await expect(gateway.start()).rejects.toThrow(
      "signature verification failed",
    );
    gateway = null; // start failed, nothing to stop
  }, 30_000);

  it("enforced mode throws on tampered constitution", async () => {
    const constitutionPath = join(tmpDir, "constitution.yaml");

    // Generate keypair and write keys to disk
    const { privateKey, publicKey } = generateKeypair();
    const privKeyPath = join(tmpDir, "private.pem");
    const pubKeyPath = join(tmpDir, "public.pem");
    writeFileSync(privKeyPath, exportPrivateKeyPem(privateKey));
    writeFileSync(pubKeyPath, exportPublicKeyPem(publicKey));

    // Create and sign a valid constitution
    writeFileSync(constitutionPath, makeConstitutionYaml());
    const constitution = loadConstitution(constitutionPath);
    const signed = signConstitution(constitution, privateKey, "test-signer");
    saveConstitution(signed, constitutionPath);

    // Tamper with the constitution after signing
    const rawYaml = readFileSync(constitutionPath, "utf-8");
    const tampered = rawYaml.replace("test-agent", "tampered-agent");
    writeFileSync(constitutionPath, tampered);

    const config: GatewayConfig = {
      listen: { transport: "stdio" },
      constitution: {
        path: constitutionPath,
        public_key_path: pubKeyPath,
      },
      enforcement: {
        mode: "enforced",
        default_policy: "allow",
      },
      downstreams: [
        {
          name: "echo",
          command: "npx",
          args: ["tsx", ECHO_SERVER],
        },
      ],
    };

    gateway = new SannaGateway(config);
    await expect(gateway.start()).rejects.toThrow(
      "signature verification failed",
    );
    gateway = null; // start failed, nothing to stop
  }, 30_000);

  it("enforced mode with valid signature starts successfully; every receipt binds the exact signed revision", async () => {
    const fx = writeFixture(2);
    const receipts = await runSession(fx.config);

    const constitution = loadConstitution(fx.config.constitution.path);
    const revision = computeConstitutionRevision(constitution, fx.authorPublicKey);
    for (const r of receipts) {
      expect(r.constitution_ref).toMatchObject({
        signature_verified: true,
        scheme: "constitution_sig_v2",
        key_id: revision.author_key_id,
        policy_hash: revision.policy_hash,
      });
      const linkage = verifyReceiptRevisionLinkage(r, constitution, fx.authorPublicKey, fx.receiptPublicKey);
      expect(linkage.verdict, linkage.errors.join("; ")).toBe("verified");
    }
  }, 30_000);

  it("permissive mode with invalid signature logs warning but starts", async () => {
    const constitutionPath = join(tmpDir, "constitution.yaml");
    writeFileSync(constitutionPath, makeConstitutionYaml());

    const { privateKey, publicKey } = generateKeypair();
    const pubKeyPath = join(tmpDir, "public.pem");
    writeFileSync(pubKeyPath, exportPublicKeyPem(publicKey));

    const config: GatewayConfig = {
      listen: { transport: "stdio" },
      constitution: {
        path: constitutionPath,
        public_key_path: pubKeyPath,
      },
      enforcement: {
        mode: "permissive",
        default_policy: "allow",
      },
      downstreams: [
        {
          name: "echo",
          command: "npx",
          args: ["tsx", ECHO_SERVER],
        },
      ],
    };

    // Capture stderr to verify the warning
    const stderrChunks: Buffer[] = [];
    const originalWrite = process.stderr.write;
    process.stderr.write = function (chunk: any, ...args: any[]) {
      stderrChunks.push(Buffer.from(chunk));
      return originalWrite.call(process.stderr, chunk, ...args);
    } as typeof process.stderr.write;

    try {
      gateway = new SannaGateway(config);
      await expect(gateway.start()).resolves.not.toThrow();

      const stderrOutput = Buffer.concat(stderrChunks).toString("utf-8");
      expect(stderrOutput).toContain("WARNING");
    } finally {
      process.stderr.write = originalWrite;
    }
  }, 30_000);

  it("enforced (the default when mode is omitted) without public_key_path is refused before any receipt store or downstream is created", async () => {
    const fx = writeFixture(2);
    const spawnedFile = join(tmpDir, "downstream-spawned.txt");
    const configPath = join(tmpDir, "gateway.yaml");
    writeFileSync(
      configPath,
      yaml.dump({
        gateway: {
          constitution: { path: fx.config.constitution.path },
          receipts: { store_path: "receipts.db" },
        },
        downstreams: [{
          name: "sentinel",
          command: process.execPath,
          args: ["-e", `require("node:fs").writeFileSync(${JSON.stringify(spawnedFile)}, "spawned")`],
        }],
      }),
      { mode: 0o600 },
    );
    const config = loadGatewayConfig(configPath);
    expect(config.enforcement.mode).toBe("enforced");

    const started = new SannaGateway(config).start();
    await expect(started).rejects.toThrow(GatewayConfigError);
    await expect(started).rejects.toThrow(/requires constitution\.public_key_path/);
    expect(existsSync(config.receipts!.store_path!)).toBe(false);
    expect(existsSync(spawnedFile)).toBe(false);
  }, 30_000);

  it("a malformed public_key_path is a config error even in advisory mode", async () => {
    const fx = writeFixture(2);
    writeFileSync(fx.config.constitution.public_key_path!, "not a key");
    const config: GatewayConfig = { ...fx.config, enforcement: { mode: "advisory", default_policy: "allow" } };
    const started = new SannaGateway(config).start();
    await expect(started).rejects.toThrow(GatewayConfigError);
    await expect(started).rejects.toThrow(/constitution\.public_key_path .* could not be loaded/);
  }, 30_000);
});

describe("Legacy constitution_sig_v1 policies", () => {
  it("still verify for archives; enforced refuses them, advisory runs them without linking receipts to an exact revision", async () => {
    const fx = writeFixture(1);
    const constitution = loadConstitution(fx.config.constitution.path);
    expect(constitution.provenance.signature?.scheme).toBe("constitution_sig_v1");
    expect(verifyConstitutionSignature(constitution, fx.authorPublicKey)).toBe(true);

    await expect(new SannaGateway(fx.config).start()).rejects.toThrow(
      /does not authenticate the exact active revision/,
    );

    const receipts = await runSession({
      ...fx.config,
      enforcement: { mode: "advisory", default_policy: "allow" },
    });
    for (const r of receipts) {
      expect(r.constitution_ref).toMatchObject({
        scheme: "constitution_sig_v1",
        signature_verified: true,
        signature: constitution.provenance.signature!.value,
      });
      const linkage = verifyReceiptRevisionLinkage(r, constitution, fx.authorPublicKey, fx.receiptPublicKey);
      expect(linkage.receipt_signature_verified).toBe(true);
      expect(linkage.verdict).toBe("not_evaluated");
    }
  }, 30_000);
});
