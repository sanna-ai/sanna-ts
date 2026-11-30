/**
 * MCP diagnostics for a legitimately configured non-Ed25519 key.
 *
 * Sanna signatures are Ed25519 only. When the server is configured with an
 * RSA or ECDSA key file, tools must refuse with an actionable error result
 * naming the key and its algorithm instead of signing or verifying with it.
 */

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { generateKeyPairSync } from "node:crypto";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createSannaServer } from "../src/server.js";
import type { SannaMCPConfig } from "../src/server.js";
import {
  generateKeypair,
  exportPrivateKeyPem,
  exportPublicKeyPem,
  signConstitution,
  saveConstitution,
  generateReceipt,
  signReceipt,
  getKeyId,
} from "@sanna-ai/core";
import type { Constitution } from "@sanna-ai/core";

let tmpDir: string;

beforeEach(() => {
  tmpDir = mkdtempSync(join(tmpdir(), "sanna-mcp-keyalg-"));
  process.env.SANNA_ALLOW_TEMP_DB = "1";
});

afterEach(() => {
  rmSync(tmpDir, { recursive: true, force: true });
  delete process.env.SANNA_ALLOW_TEMP_DB;
});

function makeConstitution(): Constitution {
  return {
    schema_version: "1.0.0",
    identity: {
      agent_name: "mcp-keyalg-agent",
      domain: "testing",
      description: "MCP key algorithm agent",
      extensions: {},
    },
    provenance: {
      authored_by: "author@sanna.dev",
      approved_by: ["author@sanna.dev"],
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

function writeEd25519(name: string) {
  const kp = generateKeypair();
  const keyPath = join(tmpDir, `${name}.key`);
  const pubPath = join(tmpDir, `${name}.pub`);
  writeFileSync(keyPath, exportPrivateKeyPem(kp.privateKey));
  writeFileSync(pubPath, exportPublicKeyPem(kp.publicKey));
  return { ...kp, keyPath, pubPath };
}

function writeOtherAlg(name: string, alg: "ec" | "rsa") {
  const kp = alg === "ec"
    ? generateKeyPairSync("ec", { namedCurve: "prime256v1" })
    : generateKeyPairSync("rsa", { modulusLength: 2048 });
  const keyPath = join(tmpDir, `${name}.key`);
  const pubPath = join(tmpDir, `${name}.pub`);
  writeFileSync(keyPath, kp.privateKey.export({ type: "pkcs8", format: "pem" }) as string);
  writeFileSync(pubPath, kp.publicKey.export({ type: "spki", format: "pem" }) as string);
  return { keyPath, pubPath };
}

function writeSignedConstitution(authorPrivateKey: Parameters<typeof signConstitution>[1]): string {
  const path = join(tmpDir, "constitution.yaml");
  saveConstitution(signConstitution(makeConstitution(), authorPrivateKey, "author@sanna.dev"), path);
  return path;
}

async function callTool(config: SannaMCPConfig, name: string, args: Record<string, unknown>): Promise<any> {
  const server = createSannaServer(config);
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  const client = new Client({ name: "test-client", version: "1.0.0" });
  await client.connect(clientTransport);
  try {
    return await client.callTool({ name, arguments: args });
  } finally {
    await client.close();
    await server.close();
  }
}

const RECEIPT_ARGS = {
  query: "What is the policy?",
  response: "The policy states rules about testing.",
  context: "Policy details about testing.",
};

function text(result: any): string {
  return (result.content as any)[0].text as string;
}

describe("MCP server refuses non-Ed25519 key configuration with actionable errors", () => {
  it("operator signing with an ECDSA signing key is refused and nothing is signed", async () => {
    const author = writeEd25519("author");
    const operator = writeOtherAlg("operator-ec", "ec");
    const config: SannaMCPConfig = {
      signingKeyPath: operator.keyPath,
      publicKeyPath: author.pubPath,
      constitutionPath: writeSignedConstitution(author.privateKey),
      dbPath: join(tmpDir, "receipts.db"),
    };

    const result = await callTool(config, "sanna_generate_receipt", RECEIPT_ARGS);

    expect(result.isError).toBe(true);
    const msg = text(result);
    expect(msg).toContain("Operator signing refused: pinned operator signing key could not be loaded");
    expect(msg).toContain("must be an Ed25519 private key");
    expect(msg).toContain("algorithm 'ec'");
    expect(msg).not.toContain("receipt_signature");
  });

  it("operator signing with an RSA pinned author key is refused", async () => {
    const operator = writeEd25519("operator");
    const author = writeEd25519("author");
    const rsaAuthor = writeOtherAlg("author-rsa", "rsa");
    const config: SannaMCPConfig = {
      signingKeyPath: operator.keyPath,
      publicKeyPath: rsaAuthor.pubPath,
      constitutionPath: writeSignedConstitution(author.privateKey),
      dbPath: join(tmpDir, "receipts.db"),
    };

    const result = await callTool(config, "sanna_generate_receipt", RECEIPT_ARGS);

    expect(result.isError).toBe(true);
    expect(text(result)).toMatch(
      /pinned trusted author key could not be loaded: .*must be an Ed25519 public key.*algorithm 'rsa'/,
    );
  });

  it("verify_receipt with the operator default refuses an ECDSA signing key", async () => {
    const operator = writeOtherAlg("operator-ec", "ec");
    const config: SannaMCPConfig = { signingKeyPath: operator.keyPath };
    const receipt = signReceipt(
      generateReceipt({ correlation_id: "mcp-keyalg", inputs: { query: "q" }, outputs: { response: "r" }, checks: [] }) as unknown as Record<string, unknown>,
      generateKeypair().privateKey,
      "operator",
    );

    const result = await callTool(config, "sanna_verify_receipt", { receipt_json: JSON.stringify(receipt) });

    expect(result.isError).toBe(true);
    expect(text(result)).toMatch(
      /Receipt verification refused: pinned operator signing key could not be loaded: .*must be an Ed25519 private key.*algorithm 'ec'/,
    );
  });

  it("verify_receipt with an explicit RSA public_key_path returns an actionable error", async () => {
    const rsa = writeOtherAlg("verifier-rsa", "rsa");
    const receipt = signReceipt(
      generateReceipt({ correlation_id: "mcp-keyalg", inputs: { query: "q" }, outputs: { response: "r" }, checks: [] }) as unknown as Record<string, unknown>,
      generateKeypair().privateKey,
      "operator",
    );

    const result = await callTool({}, "sanna_verify_receipt", {
      receipt_json: JSON.stringify(receipt),
      public_key_path: rsa.pubPath,
    });

    expect(result.isError).toBe(true);
    expect(text(result)).toMatch(/must be an Ed25519 public key.*algorithm 'rsa'/);
  });

  it("an all-Ed25519 operator configuration still signs receipt_sig_v1 receipts", async () => {
    const author = writeEd25519("author");
    const operator = writeEd25519("operator");
    const config: SannaMCPConfig = {
      signingKeyPath: operator.keyPath,
      publicKeyPath: author.pubPath,
      constitutionPath: writeSignedConstitution(author.privateKey),
      dbPath: join(tmpDir, "receipts.db"),
    };

    const result = await callTool(config, "sanna_generate_receipt", RECEIPT_ARGS);

    expect(result.isError).toBeFalsy();
    const receipt = JSON.parse(text(result));
    expect(receipt.receipt_signature.scheme).toBe("receipt_sig_v1");
    expect(receipt.receipt_signature.key_id).toBe(getKeyId(operator.publicKey));
  });
});
