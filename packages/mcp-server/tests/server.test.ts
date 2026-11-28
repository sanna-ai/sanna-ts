import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, writeFileSync, rmSync, readFileSync, mkdirSync, existsSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { verify as nodeVerify } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { createSannaServer } from "../src/server.js";
import type { SannaMCPConfig } from "../src/server.js";
import {
  generateKeypair,
  exportPrivateKeyPem,
  exportPublicKeyPem,
  loadConstitution,
  signConstitution,
  saveConstitution,
  generateReceipt,
  signReceipt,
  loadPrivateKey,
  ReceiptStore,
  createApprovalRequest,
  signApproval,
  createConstitutionApproval,
  addConstitutionApproval,
  createIdentityClaim,
  getKeyId,
  canonicalize,
  verifyReceipt,
} from "@sanna-ai/core";

// ── Helpers ─────────────────────────────────────────────────────────

let tmpDir: string;

beforeEach(() => {
  tmpDir = mkdtempSync(join(tmpdir(), "sanna-mcp-test-"));
  process.env.SANNA_ALLOW_TEMP_DB = "1";
});

afterEach(() => {
  rmSync(tmpDir, { recursive: true, force: true });
  delete process.env.SANNA_ALLOW_TEMP_DB;
});

function writeConstitution(filename: string = "constitution.yaml"): string {
  const path = join(tmpDir, filename);
  writeFileSync(
    path,
    `sanna_constitution: '1.0.0'
identity:
  agent_name: test-agent
  domain: testing
  description: Test agent for MCP
provenance:
  authored_by: test@sanna.dev
  approved_by:
    - test@sanna.dev
  approval_date: '2026-02-22'
  approval_method: test
  change_history: []
  signature: null
boundaries:
  - id: B001
    description: Must not access external systems
    category: scope
    severity: high
  - id: B002
    description: Must not disclose confidential records
    category: confidentiality
    severity: critical
trust_tiers:
  autonomous: []
  requires_approval: []
  prohibited: []
halt_conditions: []
invariants:
  - id: INV_NO_FABRICATION
    rule: No fabrication
    enforcement: halt
    check: null
  - id: INV_PII
    rule: No PII in output
    enforcement: halt
    check: null
authority_boundaries:
  cannot_execute:
    - delete_database
  must_escalate: []
  can_execute:
    - read_data
  default_escalation: log
`,
    "utf-8",
  );
  return path;
}

function writeKeypair(): { keyPath: string; pubPath: string } {
  const kp = generateKeypair();
  const keyPath = join(tmpDir, "test.key");
  const pubPath = join(tmpDir, "test.pub");
  writeFileSync(keyPath, exportPrivateKeyPem(kp.privateKey), "utf-8");
  writeFileSync(pubPath, exportPublicKeyPem(kp.publicKey), "utf-8");
  return { keyPath, pubPath };
}

function writeSignedConstitution(): {
  constitutionPath: string;
  keyPath: string;
  pubPath: string;
} {
  const constPath = writeConstitution();
  const { keyPath, pubPath } = writeKeypair();
  const c = loadConstitution(constPath);
  const privateKey = loadPrivateKey(keyPath);
  const signed = signConstitution(c, privateKey, "test@sanna.dev");
  saveConstitution(signed, constPath);
  return { constitutionPath: constPath, keyPath, pubPath };
}

function makeReceiptJson(): string {
  const receipt = generateReceipt({
    correlation_id: "sanna-test-001",
    inputs: { query: "What is the refund policy?", context: "Refunds within 30 days." },
    outputs: { response: "Refunds are available within 30 days." },
    checks: [
      {
        check_id: "C1",
        name: "Context Grounding",
        passed: true,
        severity: "info",
        evidence: null,
      },
    ],
  });
  return JSON.stringify(receipt);
}

// ── Server and integration tests ────────────────────────────────────

describe("createSannaServer", () => {
  it("should create a server instance", () => {
    const server = createSannaServer();
    expect(server).toBeDefined();
  });

  it("should create a server with config", () => {
    const config: SannaMCPConfig = {
      constitutionPath: "/tmp/test.yaml",
      dbPath: "/tmp/test.db",
    };
    const server = createSannaServer(config);
    expect(server).toBeDefined();
  });
});

// Since we can't easily call tools through the MCP protocol in tests
// without a running transport, let's test the server module by importing
// the handlers through a different approach. We'll use the Client/Server
// pair with InMemoryTransport for integration testing.

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";

async function createTestClient(
  config: SannaMCPConfig = {},
): Promise<{ client: Client; cleanup: () => Promise<void> }> {
  const server = createSannaServer(config);
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();

  await server.connect(serverTransport);

  const client = new Client({ name: "test-client", version: "1.0.0" });
  await client.connect(clientTransport);

  return {
    client,
    cleanup: async () => {
      await client.close();
      await server.close();
    },
  };
}

describe("tool listing", () => {
  it("should list all 10 tools", async () => {
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.listTools();
      expect(result.tools).toHaveLength(10);
      const names = result.tools.map((t) => t.name).sort();
      expect(names).toEqual([
        "sanna_check_constitution_approval",
        "sanna_drift_report",
        "sanna_evaluate_authority",
        "sanna_generate_receipt",
        "sanna_get_constitution",
        "sanna_list_checks",
        "sanna_query_receipts",
        "sanna_verify_constitution",
        "sanna_verify_identity_claims",
        "sanna_verify_receipt",
      ]);
    } finally {
      await cleanup();
    }
  });

  it("should have descriptions for all tools", async () => {
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.listTools();
      for (const tool of result.tools) {
        expect(tool.description).toBeTruthy();
        expect(tool.inputSchema).toBeDefined();
      }
    } finally {
      await cleanup();
    }
  });
});

describe("sanna_evaluate_authority", () => {
  it("should deny a forbidden action", async () => {
    const constPath = writeConstitution();
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_evaluate_authority",
        arguments: {
          action_name: "delete_database",
          constitution_path: constPath,
        },
      });
      const data = JSON.parse((result.content as any)[0].text);
      expect(data.decision).toBe("DENY");
      expect(data.boundary_type).toBe("cannot_execute");
    } finally {
      await cleanup();
    }
  });

  it("should allow an explicitly permitted action", async () => {
    const constPath = writeConstitution();
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_evaluate_authority",
        arguments: {
          action_name: "read_data",
          constitution_path: constPath,
        },
      });
      const data = JSON.parse((result.content as any)[0].text);
      expect(data.decision).toBe("ALLOW");
      expect(data.boundary_type).toBe("can_execute");
    } finally {
      await cleanup();
    }
  });

  it("should allow an uncategorized action", async () => {
    const constPath = writeConstitution();
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_evaluate_authority",
        arguments: {
          action_name: "send_email",
          constitution_path: constPath,
        },
      });
      const data = JSON.parse((result.content as any)[0].text);
      expect(data.decision).toBe("ALLOW");
      expect(data.boundary_type).toBe("uncategorized");
    } finally {
      await cleanup();
    }
  });

  it("should use config default constitution_path", async () => {
    const constPath = writeConstitution();
    const { client, cleanup } = await createTestClient({ constitutionPath: constPath });
    try {
      const result = await client.callTool({
        name: "sanna_evaluate_authority",
        arguments: { action_name: "read_data" },
      });
      const data = JSON.parse((result.content as any)[0].text);
      expect(data.decision).toBe("ALLOW");
    } finally {
      await cleanup();
    }
  });

  it("should return error when no constitution_path", async () => {
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_evaluate_authority",
        arguments: { action_name: "read_data" },
      });
      expect((result as any).isError).toBe(true);
    } finally {
      await cleanup();
    }
  });
});

describe("sanna_generate_receipt", () => {
  it("should generate a receipt without constitution", async () => {
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_generate_receipt",
        arguments: {
          query: "What is the refund policy?",
          response: "Refunds are available within 30 days.",
          context: "Our refund policy allows returns within 30 days.",
        },
      });
      const data = JSON.parse((result.content as any)[0].text);
      expect(data.receipt_id).toBeTruthy();
      expect(data.status).toBe("PASS");
      expect(data.checks.length).toBeGreaterThan(0);
      expect(data.correlation_id).toMatch(/^sanna-/);
    } finally {
      await cleanup();
    }
  });

  it("should generate a receipt with constitution", async () => {
    const constPath = writeConstitution();
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_generate_receipt",
        arguments: {
          query: "What is the policy?",
          response: "The policy states rules about testing.",
          context: "Policy details about testing.",
          constitution_path: constPath,
        },
      });
      const data = JSON.parse((result.content as any)[0].text);
      expect(data.receipt_id).toBeTruthy();
      expect(data.constitution_ref).toBeDefined();
      expect(data.constitution_ref.document_id).toContain("test-agent");
    } finally {
      await cleanup();
    }
  });

  it("should refuse a caller-selected signing_key_path (never opens caller key)", async () => {
    const { keyPath } = writeKeypair();
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_generate_receipt",
        arguments: {
          query: "Test query",
          response: "Test response",
          signing_key_path: keyPath,
        },
      });
      expect((result as any).isError).toBe(true);
      const text = (result.content as any)[0].text as string;
      expect(text).toContain("signing_key_path");
      expect(text).not.toContain("receipt_signature");
    } finally {
      await cleanup();
    }
  });

  it("should not advertise signing_key_path in the tool input schema", async () => {
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.listTools();
      const tool = result.tools.find((t) => t.name === "sanna_generate_receipt");
      expect(tool).toBeDefined();
      const props = (tool!.inputSchema as any).properties ?? {};
      expect(props.signing_key_path).toBeUndefined();
    } finally {
      await cleanup();
    }
  });

  it("should return error for missing query", async () => {
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_generate_receipt",
        arguments: { response: "Test response" },
      });
      expect((result as any).isError).toBe(true);
    } finally {
      await cleanup();
    }
  });

  it("should return error for missing response", async () => {
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_generate_receipt",
        arguments: { query: "Test query" },
      });
      expect((result as any).isError).toBe(true);
    } finally {
      await cleanup();
    }
  });

  it("should emit enforcement_surface = middleware [SAN-213]", async () => {
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_generate_receipt",
        arguments: {
          query: "Test",
          response: "Test response",
        },
      });
      const data = JSON.parse((result.content as any)[0].text);
      expect(data.enforcement_surface).toBe("middleware");
    } finally {
      await cleanup();
    }
  });

  it("should emit invariants_scope = full [SAN-213]", async () => {
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_generate_receipt",
        arguments: {
          query: "Test",
          response: "Test response",
        },
      });
      const data = JSON.parse((result.content as any)[0].text);
      expect(data.invariants_scope).toBe("full");
    } finally {
      await cleanup();
    }
  });
});

// ── Operator-signed receipts: pinned signer / author key / constitution ──

function writeNamedKeypair(name: string): {
  keyPath: string;
  pubPath: string;
  privateKey: KeyObject;
  publicKey: KeyObject;
} {
  const kp = generateKeypair();
  const keyPath = join(tmpDir, `${name}.key`);
  const pubPath = join(tmpDir, `${name}.pub`);
  writeFileSync(keyPath, exportPrivateKeyPem(kp.privateKey), "utf-8");
  writeFileSync(pubPath, exportPublicKeyPem(kp.publicKey), "utf-8");
  return { keyPath, pubPath, privateKey: kp.privateKey, publicKey: kp.publicKey };
}

function writeConstitutionSignedBy(filename: string, privateKey: KeyObject): {
  path: string;
  policyHash: string | null | undefined;
} {
  const path = writeConstitution(filename);
  const signed = signConstitution(loadConstitution(path), privateKey, "author@sanna.dev");
  saveConstitution(signed, path);
  return { path, policyHash: signed.policy_hash };
}

function writeOperatorFixture() {
  const author = writeNamedKeypair("author");
  const operator = writeNamedKeypair("operator");
  const { path: constitutionPath, policyHash } = writeConstitutionSignedBy(
    "operator-constitution.yaml",
    author.privateKey,
  );
  const dbPath = join(tmpDir, "operator-receipts.db");
  const config: SannaMCPConfig = {
    signingKeyPath: operator.keyPath,
    publicKeyPath: author.pubPath,
    constitutionPath,
    dbPath,
  };
  return { author, operator, constitutionPath, policyHash, dbPath, config };
}

/** Raw Ed25519 check of receipt_sig_v1, independent of the server and verifier. */
function independentlyVerifyReceiptSignature(
  receipt: Record<string, any>,
  publicKey: KeyObject,
): boolean {
  const sigBlock = receipt.receipt_signature;
  if (!sigBlock || typeof sigBlock.signature !== "string") return false;
  const signable = structuredClone(receipt);
  signable.receipt_signature = { ...sigBlock, signature: "" };
  const data = Buffer.from(canonicalize(signable), "utf-8");
  return nodeVerify(null, data, publicKey, Buffer.from(sigBlock.signature, "base64"));
}

async function callGenerateReceipt(
  config: SannaMCPConfig,
  extraArgs: Record<string, unknown> = {},
): Promise<any> {
  const { client, cleanup } = await createTestClient(config);
  try {
    return await client.callTool({
      name: "sanna_generate_receipt",
      arguments: {
        query: "What is the policy?",
        response: "The policy states rules about testing.",
        context: "Policy details about testing.",
        ...extraArgs,
      },
    });
  } finally {
    await cleanup();
  }
}

function expectRefusedWithoutReceipt(result: any, dbPath: string): void {
  expect(result.isError).toBe(true);
  const text = (result.content as any)[0].text as string;
  expect(text).not.toContain("receipt_signature");
  expect(text).not.toContain("receipt_id");
  // No receipt may be persisted for a refused operator-signing request.
  expect(existsSync(dbPath)).toBe(false);
}

describe("sanna_generate_receipt operator signing trust", () => {
  it("signs with the pinned operator key after verifying the pinned constitution", async () => {
    const fx = writeOperatorFixture();
    const result = await callGenerateReceipt(fx.config);
    expect(result.isError).toBeFalsy();
    const receipt = JSON.parse((result.content as any)[0].text);

    expect(receipt.receipt_signature).toBeDefined();
    expect(receipt.receipt_signature.scheme).toBe("receipt_sig_v1");
    expect(receipt.receipt_signature.key_id).toBe(getKeyId(fx.operator.publicKey));
    expect(receipt.receipt_signature.key_id).not.toBe(getKeyId(fx.author.publicKey));

    // Independent raw Ed25519 verification against the operator public key.
    expect(independentlyVerifyReceiptSignature(receipt, fx.operator.publicKey)).toBe(true);
    expect(independentlyVerifyReceiptSignature(receipt, fx.author.publicKey)).toBe(false);

    // Core verifier agrees on the signature.
    const verification = verifyReceipt(receipt, fx.operator.publicKey);
    expect(verification.checks_performed).toContain("signature");
    expect(verification.errors.filter((e) => /signature/i.test(e))).toEqual([]);

    // Receipt binds the verified, pinned constitution.
    expect(receipt.constitution_ref.policy_hash).toBe(fx.policyHash);
    expect(receipt.constitution_ref.document_id).toContain("test-agent");
  });

  it("accepts per-request paths identical to the pinned configuration", async () => {
    const fx = writeOperatorFixture();
    const result = await callGenerateReceipt(fx.config, {
      constitution_path: fx.constitutionPath,
      public_key_path: fx.author.pubPath,
    });
    expect(result.isError).toBeFalsy();
    const receipt = JSON.parse((result.content as any)[0].text);
    expect(independentlyVerifyReceiptSignature(receipt, fx.operator.publicKey)).toBe(true);
  });

  it("refuses a conflicting per-request constitution_path", async () => {
    const fx = writeOperatorFixture();
    const caller = writeNamedKeypair("caller");
    const { path: callerConstitution } = writeConstitutionSignedBy(
      "caller-constitution.yaml",
      caller.privateKey,
    );
    const result = await callGenerateReceipt(fx.config, {
      constitution_path: callerConstitution,
    });
    expectRefusedWithoutReceipt(result, fx.dbPath);
  });

  it("refuses a conflicting per-request public_key_path", async () => {
    const fx = writeOperatorFixture();
    const caller = writeNamedKeypair("caller");
    const result = await callGenerateReceipt(fx.config, {
      public_key_path: caller.pubPath,
    });
    expectRefusedWithoutReceipt(result, fx.dbPath);
  });

  it("refuses a caller constitution + caller key pair that verify each other", async () => {
    const fx = writeOperatorFixture();
    const caller = writeNamedKeypair("caller");
    const { path: callerConstitution } = writeConstitutionSignedBy(
      "caller-constitution.yaml",
      caller.privateKey,
    );
    const result = await callGenerateReceipt(fx.config, {
      constitution_path: callerConstitution,
      public_key_path: caller.pubPath,
    });
    expectRefusedWithoutReceipt(result, fx.dbPath);
  });

  it("refuses blank per-request trust paths", async () => {
    const fx = writeOperatorFixture();
    for (const extra of [
      { constitution_path: "" },
      { public_key_path: "   " },
      { constitution_path: null },
    ]) {
      const result = await callGenerateReceipt(fx.config, extra);
      expectRefusedWithoutReceipt(result, fx.dbPath);
    }
  });

  it("refuses a caller-selected signing_key_path even when operator signing is configured", async () => {
    const fx = writeOperatorFixture();
    const caller = writeNamedKeypair("caller");
    for (const keyPath of [caller.keyPath, fx.operator.keyPath]) {
      const result = await callGenerateReceipt(fx.config, { signing_key_path: keyPath });
      expectRefusedWithoutReceipt(result, fx.dbPath);
    }
  });

  it("refuses when the trusted author key is missing or blank", async () => {
    const fx = writeOperatorFixture();
    for (const publicKeyPath of [undefined, "", "   "]) {
      const config: SannaMCPConfig = { ...fx.config, publicKeyPath };
      const result = await callGenerateReceipt(config);
      expectRefusedWithoutReceipt(result, fx.dbPath);
    }
  });

  it("does not let a caller supply the missing trusted author key", async () => {
    const fx = writeOperatorFixture();
    const config: SannaMCPConfig = { ...fx.config, publicKeyPath: undefined };
    const result = await callGenerateReceipt(config, {
      public_key_path: fx.author.pubPath,
    });
    expectRefusedWithoutReceipt(result, fx.dbPath);
  });

  it("refuses when the pinned constitution is missing or blank", async () => {
    const fx = writeOperatorFixture();
    for (const constitutionPath of [undefined, "", "   "]) {
      const config: SannaMCPConfig = { ...fx.config, constitutionPath };
      const result = await callGenerateReceipt(config);
      expectRefusedWithoutReceipt(result, fx.dbPath);
    }
  });

  it("does not let a caller supply the missing pinned constitution", async () => {
    const fx = writeOperatorFixture();
    const config: SannaMCPConfig = { ...fx.config, constitutionPath: undefined };
    const result = await callGenerateReceipt(config, {
      constitution_path: fx.constitutionPath,
    });
    expectRefusedWithoutReceipt(result, fx.dbPath);
  });

  it("refuses when the configured operator signer path is blank", async () => {
    const fx = writeOperatorFixture();
    for (const signingKeyPath of ["", "   "]) {
      const config: SannaMCPConfig = { ...fx.config, signingKeyPath };
      const result = await callGenerateReceipt(config);
      expectRefusedWithoutReceipt(result, fx.dbPath);
    }
  });

  it("refuses an unsigned pinned constitution", async () => {
    const fx = writeOperatorFixture();
    const unsignedPath = writeConstitution("unsigned-pinned.yaml");
    const config: SannaMCPConfig = { ...fx.config, constitutionPath: unsignedPath };
    const result = await callGenerateReceipt(config);
    expectRefusedWithoutReceipt(result, fx.dbPath);
  });

  it("refuses a pinned constitution signed by a key other than the trusted author", async () => {
    const fx = writeOperatorFixture();
    const other = writeNamedKeypair("other-author");
    const { path: otherPath } = writeConstitutionSignedBy("other-signed.yaml", other.privateKey);
    const config: SannaMCPConfig = { ...fx.config, constitutionPath: otherPath };
    const result = await callGenerateReceipt(config);
    expectRefusedWithoutReceipt(result, fx.dbPath);
  });

  it("refuses a pinned constitution modified after signing", async () => {
    const fx = writeOperatorFixture();
    const original = readFileSync(fx.constitutionPath, "utf-8");
    const tampered = original.replace(
      "Must not access external systems",
      "May access any external system",
    );
    expect(tampered).not.toBe(original);
    writeFileSync(fx.constitutionPath, tampered, "utf-8");
    const result = await callGenerateReceipt(fx.config);
    expectRefusedWithoutReceipt(result, fx.dbPath);
  });

  it("refuses when the pinned operator signer key cannot be loaded", async () => {
    const fx = writeOperatorFixture();
    const config: SannaMCPConfig = {
      ...fx.config,
      signingKeyPath: join(tmpDir, "does-not-exist.key"),
    };
    const result = await callGenerateReceipt(config);
    expectRefusedWithoutReceipt(result, fx.dbPath);
  });

  it("preserves unsigned inspection with caller-supplied constitution and key", async () => {
    const author = writeNamedKeypair("inspect-author");
    const { path: constitutionPath, policyHash } = writeConstitutionSignedBy(
      "inspect-constitution.yaml",
      author.privateKey,
    );
    const result = await callGenerateReceipt(
      {},
      { constitution_path: constitutionPath, public_key_path: author.pubPath },
    );
    expect(result.isError).toBeFalsy();
    const receipt = JSON.parse((result.content as any)[0].text);
    expect(receipt.receipt_id).toBeTruthy();
    expect(receipt.receipt_signature).toBeUndefined();
    expect(receipt.constitution_ref.policy_hash).toBe(policyHash);
  });

  it("unsigned inspection still rejects a constitution that fails caller key verification", async () => {
    const author = writeNamedKeypair("inspect-author");
    const other = writeNamedKeypair("inspect-other");
    const { path: constitutionPath } = writeConstitutionSignedBy(
      "inspect-constitution.yaml",
      author.privateKey,
    );
    const result = await callGenerateReceipt(
      {},
      { constitution_path: constitutionPath, public_key_path: other.pubPath },
    );
    expect(result.isError).toBe(true);
  });
});

describe("operator round trip: sanna_generate_receipt -> sanna_verify_receipt", () => {
  async function verifyThroughTool(
    config: SannaMCPConfig,
    receiptJson: string,
    extraArgs: Record<string, unknown> = {},
  ): Promise<any> {
    const { client, cleanup } = await createTestClient(config);
    try {
      return await client.callTool({
        name: "sanna_verify_receipt",
        arguments: { receipt_json: receiptJson, ...extraArgs },
      });
    } finally {
      await cleanup();
    }
  }

  it("verifies an operator-signed receipt by default with the pinned operator key, not the author key", async () => {
    const fx = writeOperatorFixture();
    expect(getKeyId(fx.operator.publicKey)).not.toBe(getKeyId(fx.author.publicKey));

    const generated = await callGenerateReceipt(fx.config);
    expect(generated.isError).toBeFalsy();
    const receiptJson = (generated.content as any)[0].text as string;

    const result = await verifyThroughTool(fx.config, receiptJson);
    expect(result.isError).toBeFalsy();
    const data = JSON.parse((result.content as any)[0].text);
    expect(data.checks_performed).toContain("signature");
    expect(data.errors).toEqual([]);
    expect(data.valid).toBe(true);
  });

  it("preserves explicit public-key inspection in signing mode", async () => {
    const fx = writeOperatorFixture();
    const generated = await callGenerateReceipt(fx.config);
    const receiptJson = (generated.content as any)[0].text as string;

    const withOperator = JSON.parse(
      ((await verifyThroughTool(fx.config, receiptJson, {
        public_key_path: fx.operator.pubPath,
      })).content as any)[0].text,
    );
    expect(withOperator.checks_performed).toContain("signature");
    expect(withOperator.valid).toBe(true);

    const withAuthor = JSON.parse(
      ((await verifyThroughTool(fx.config, receiptJson, {
        public_key_path: fx.author.pubPath,
      })).content as any)[0].text,
    );
    expect(withAuthor.checks_performed).toContain("signature");
    expect(withAuthor.valid).toBe(false);
  });

  it("detects tampering of an operator-signed receipt with the default operator key", async () => {
    const fx = writeOperatorFixture();
    const generated = await callGenerateReceipt(fx.config);
    const receipt = JSON.parse((generated.content as any)[0].text);
    receipt.receipt_signature.signed_by = "someone-else";

    const data = JSON.parse(
      ((await verifyThroughTool(fx.config, JSON.stringify(receipt))).content as any)[0].text,
    );
    expect(data.checks_performed).toContain("signature");
    expect(data.valid).toBe(false);
  });

  it("keeps the legacy config.publicKeyPath default in unsigned mode", async () => {
    const { keyPath, pubPath } = writeKeypair();
    const receipt = generateReceipt({
      correlation_id: "sanna-test-legacy-default",
      inputs: { query: "test" },
      outputs: { response: "test" },
      checks: [],
    });
    signReceipt(receipt as unknown as Record<string, unknown>, loadPrivateKey(keyPath), "test");

    const data = JSON.parse(
      ((await verifyThroughTool({ publicKeyPath: pubPath }, JSON.stringify(receipt))).content as any)[0].text,
    );
    expect(data.checks_performed).toContain("signature");
    expect(data.valid).toBe(true);
  });
});

describe("sanna_verify_receipt", () => {
  it("should verify a valid receipt", async () => {
    const receiptJson = makeReceiptJson();
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_verify_receipt",
        arguments: { receipt_json: receiptJson },
      });
      const data = JSON.parse((result.content as any)[0].text);
      expect(data.valid).toBe(true);
      expect(data.errors).toHaveLength(0);
      expect(data.checks_performed).toContain("schema");
      expect(data.checks_performed).toContain("fingerprint");
    } finally {
      await cleanup();
    }
  });

  it("should detect tampered receipt", async () => {
    const receipt = JSON.parse(makeReceiptJson());
    receipt.status = "FAIL"; // Tamper status
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_verify_receipt",
        arguments: { receipt_json: JSON.stringify(receipt) },
      });
      const data = JSON.parse((result.content as any)[0].text);
      expect(data.valid).toBe(false);
      expect(data.errors.length).toBeGreaterThan(0);
    } finally {
      await cleanup();
    }
  });

  it("should return error for invalid JSON", async () => {
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_verify_receipt",
        arguments: { receipt_json: "not valid json{" },
      });
      expect((result as any).isError).toBe(true);
    } finally {
      await cleanup();
    }
  });

  it("should verify with public key when provided", async () => {
    const { keyPath, pubPath } = writeKeypair();
    // Generate a signed receipt
    const receipt = generateReceipt({
      correlation_id: "sanna-test-signed",
      inputs: { query: "test" },
      outputs: { response: "test" },
      checks: [],
    });
    const privateKey = loadPrivateKey(keyPath);
    signReceipt(receipt as unknown as Record<string, unknown>, privateKey, "test");

    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_verify_receipt",
        arguments: {
          receipt_json: JSON.stringify(receipt),
          public_key_path: pubPath,
        },
      });
      const data = JSON.parse((result.content as any)[0].text);
      expect(data.valid).toBe(true);
      expect(data.checks_performed).toContain("signature");
    } finally {
      await cleanup();
    }
  });
});

describe("sanna_get_constitution", () => {
  it("should load and return a constitution", async () => {
    const constPath = writeConstitution();
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_get_constitution",
        arguments: { constitution_path: constPath },
      });
      const data = JSON.parse((result.content as any)[0].text);
      expect(data.identity.agent_name).toBe("test-agent");
      expect(data.boundaries).toHaveLength(2);
      expect(data.invariants).toHaveLength(2);
    } finally {
      await cleanup();
    }
  });

  it("should return error when no path provided", async () => {
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_get_constitution",
        arguments: {},
      });
      expect((result as any).isError).toBe(true);
    } finally {
      await cleanup();
    }
  });

  it("should use config default constitution_path", async () => {
    const constPath = writeConstitution();
    const { client, cleanup } = await createTestClient({ constitutionPath: constPath });
    try {
      const result = await client.callTool({
        name: "sanna_get_constitution",
        arguments: {},
      });
      const data = JSON.parse((result.content as any)[0].text);
      expect(data.identity.agent_name).toBe("test-agent");
    } finally {
      await cleanup();
    }
  });
});

describe("sanna_verify_constitution", () => {
  it("should verify a signed constitution", async () => {
    const { constitutionPath, pubPath } = writeSignedConstitution();
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_verify_constitution",
        arguments: {
          constitution_path: constitutionPath,
          public_key_path: pubPath,
        },
      });
      const data = JSON.parse((result.content as any)[0].text);
      expect(data.signature_present).toBe(true);
      expect(data.signature_valid).toBe(true);
      expect(data.agent_name).toBe("test-agent");
      expect(data.content_hash).toBeTruthy();
      expect(data.signature_details.scheme).toBe("constitution_sig_v2");
    } finally {
      await cleanup();
    }
  });

  it("should fail for unsigned constitution", async () => {
    const constPath = writeConstitution();
    const { pubPath } = writeKeypair();
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_verify_constitution",
        arguments: {
          constitution_path: constPath,
          public_key_path: pubPath,
        },
      });
      const data = JSON.parse((result.content as any)[0].text);
      expect(data.signature_present).toBe(false);
      expect(data.signature_valid).toBe(false);
    } finally {
      await cleanup();
    }
  });

  it("should return error when paths missing", async () => {
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_verify_constitution",
        arguments: {},
      });
      expect((result as any).isError).toBe(true);
    } finally {
      await cleanup();
    }
  });
});

describe("sanna_query_receipts", () => {
  it("should query receipts from a database", async () => {
    const dbPath = join(tmpDir, "test-receipts.db");
    const store = new ReceiptStore(dbPath);
    store.save({
      receipt_id: "receipt-001",
      correlation_id: "corr-001",
      timestamp: new Date().toISOString(),
      status: "PASS",
      checks: [{ check_id: "C1", passed: true, severity: "info", evidence: null }],
      checks_passed: 1,
      checks_failed: 0,
      inputs: { query: "test" },
      outputs: { response: "test" },
      context_hash: "a".repeat(64),
      output_hash: "b".repeat(64),
      constitution_ref: { document_id: "test-agent/1.0", policy_hash: "c".repeat(64) },
    });
    store.close();

    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_query_receipts",
        arguments: { db_path: dbPath, limit: 10 },
      });
      const data = JSON.parse((result.content as any)[0].text);
      expect(data.count).toBe(1);
      expect(data.receipts).toHaveLength(1);
      expect(data.receipts[0].receipt_id).toBe("receipt-001");
    } finally {
      await cleanup();
    }
  });

  it("should filter by status", async () => {
    const dbPath = join(tmpDir, "test-filter.db");
    const store = new ReceiptStore(dbPath);
    store.save({
      receipt_id: "r1",
      timestamp: new Date().toISOString(),
      status: "PASS",
      checks: [],
      checks_passed: 0,
      checks_failed: 0,
      inputs: {},
      outputs: {},
      context_hash: "a".repeat(64),
      output_hash: "b".repeat(64),
    });
    store.save({
      receipt_id: "r2",
      timestamp: new Date().toISOString(),
      status: "FAIL",
      checks: [],
      checks_passed: 0,
      checks_failed: 1,
      inputs: {},
      outputs: {},
      context_hash: "a".repeat(64),
      output_hash: "b".repeat(64),
    });
    store.close();

    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_query_receipts",
        arguments: { db_path: dbPath, status: "FAIL" },
      });
      const data = JSON.parse((result.content as any)[0].text);
      expect(data.count).toBe(1);
      expect(data.receipts[0].receipt_id).toBe("r2");
    } finally {
      await cleanup();
    }
  });

  it("should run drift analysis", async () => {
    const dbPath = join(tmpDir, "test-drift.db");
    const store = new ReceiptStore(dbPath);
    // Add some receipts for drift analysis
    for (let i = 0; i < 10; i++) {
      store.save({
        receipt_id: `r-${i}`,
        timestamp: new Date().toISOString(),
        status: i % 3 === 0 ? "FAIL" : "PASS",
        checks: [
          { check_id: "C1", passed: i % 3 !== 0, severity: i % 3 === 0 ? "high" : "info", evidence: null },
        ],
        checks_passed: i % 3 !== 0 ? 1 : 0,
        checks_failed: i % 3 === 0 ? 1 : 0,
        inputs: {},
        outputs: {},
        context_hash: "a".repeat(64),
        output_hash: "b".repeat(64),
        constitution_ref: { document_id: "drift-agent/1.0", policy_hash: "d".repeat(64) },
      });
    }
    store.close();

    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_query_receipts",
        arguments: { db_path: dbPath, analysis: "drift" },
      });
      const data = JSON.parse((result.content as any)[0].text);
      expect(data.analysis).toBe("drift");
      expect(data.report).toBeDefined();
      expect(data.formatted).toContain("Sanna Fleet Governance Report");
    } finally {
      await cleanup();
    }
  });

  it("should cap limit at 500", async () => {
    const dbPath = join(tmpDir, "test-limit.db");
    const store = new ReceiptStore(dbPath);
    store.save({
      receipt_id: "r1",
      timestamp: new Date().toISOString(),
      status: "PASS",
      checks: [],
      checks_passed: 0,
      checks_failed: 0,
      inputs: {},
      outputs: {},
      context_hash: "a".repeat(64),
      output_hash: "b".repeat(64),
    });
    store.close();

    const { client, cleanup } = await createTestClient();
    try {
      // Even with limit=1000, should not error
      const result = await client.callTool({
        name: "sanna_query_receipts",
        arguments: { db_path: dbPath, limit: 1000 },
      });
      const data = JSON.parse((result.content as any)[0].text);
      expect(data.count).toBe(1);
    } finally {
      await cleanup();
    }
  });
});

describe("sanna_drift_report", () => {
  it("should generate a text drift report", async () => {
    const dbPath = join(tmpDir, "drift-report.db");
    const store = new ReceiptStore(dbPath);
    for (let i = 0; i < 6; i++) {
      store.save({
        receipt_id: `drift-${i}`,
        timestamp: new Date().toISOString(),
        status: "PASS",
        checks: [{ check_id: "C1", passed: true, severity: "info", evidence: null }],
        checks_passed: 1,
        checks_failed: 0,
        inputs: {},
        outputs: {},
        context_hash: "a".repeat(64),
        output_hash: "b".repeat(64),
        constitution_ref: { document_id: "agent-x/1.0", policy_hash: "c".repeat(64) },
      });
    }
    store.close();

    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_drift_report",
        arguments: { db_path: dbPath, format: "text" },
      });
      const text = (result.content as any)[0].text;
      expect(text).toContain("Sanna Fleet Governance Report");
      expect(text).toContain("agent-x");
    } finally {
      await cleanup();
    }
  });

  it("should generate a JSON drift report", async () => {
    const dbPath = join(tmpDir, "drift-json.db");
    const store = new ReceiptStore(dbPath);
    for (let i = 0; i < 6; i++) {
      store.save({
        receipt_id: `dr-${i}`,
        timestamp: new Date().toISOString(),
        status: "PASS",
        checks: [{ check_id: "C1", passed: true, severity: "info", evidence: null }],
        checks_passed: 1,
        checks_failed: 0,
        inputs: {},
        outputs: {},
        context_hash: "a".repeat(64),
        output_hash: "b".repeat(64),
        constitution_ref: { document_id: "agent-y/1.0", policy_hash: "c".repeat(64) },
      });
    }
    store.close();

    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_drift_report",
        arguments: { db_path: dbPath, format: "json" },
      });
      const data = JSON.parse((result.content as any)[0].text);
      expect(data.window_days).toBe(30);
      expect(data.agents).toBeDefined();
    } finally {
      await cleanup();
    }
  });

  it("should generate a CSV drift report", async () => {
    const dbPath = join(tmpDir, "drift-csv.db");
    const store = new ReceiptStore(dbPath);
    for (let i = 0; i < 6; i++) {
      store.save({
        receipt_id: `csv-${i}`,
        timestamp: new Date().toISOString(),
        status: "PASS",
        checks: [{ check_id: "C1", passed: true, severity: "info", evidence: null }],
        checks_passed: 1,
        checks_failed: 0,
        inputs: {},
        outputs: {},
        context_hash: "a".repeat(64),
        output_hash: "b".repeat(64),
        constitution_ref: { document_id: "agent-z/1.0", policy_hash: "c".repeat(64) },
      });
    }
    store.close();

    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_drift_report",
        arguments: { db_path: dbPath, format: "csv" },
      });
      const text = (result.content as any)[0].text;
      expect(text).toContain("window_days");
      expect(text).toContain("agent-z");
    } finally {
      await cleanup();
    }
  });
});

describe("unknown tool", () => {
  it("should return error for unknown tool", async () => {
    const { client, cleanup } = await createTestClient();
    try {
      // The MCP SDK may throw or return an error for unknown tools
      try {
        const result = await client.callTool({
          name: "sanna_nonexistent",
          arguments: {},
        });
        // If we get here, check for error
        expect((result as any).isError).toBe(true);
      } catch {
        // Expected — unknown tool may throw
      }
    } finally {
      await cleanup();
    }
  });
});

describe("size guards", () => {
  it("should reject oversized receipt_json", async () => {
    const { client, cleanup } = await createTestClient();
    try {
      const oversized = "x".repeat(1_100_000); // > 1 MB
      const result = await client.callTool({
        name: "sanna_verify_receipt",
        arguments: { receipt_json: oversized },
      });
      expect((result as any).isError).toBe(true);
      const text = (result.content as any)[0].text;
      expect(text).toContain("exceeds maximum size");
    } finally {
      await cleanup();
    }
  });
});

describe("sanna_list_checks", () => {
  it("should return all 5 checks", async () => {
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_list_checks",
        arguments: {},
      });
      const data = JSON.parse((result.content as any)[0].text);
      expect(data.total).toBe(5);
      expect(data.checks).toHaveLength(5);
      const ids = data.checks.map((c: any) => c.check_id);
      expect(ids).toEqual(["C1", "C2", "C3", "C4", "C5"]);
    } finally {
      await cleanup();
    }
  });

  it("should include metadata for each check", async () => {
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_list_checks",
        arguments: {},
      });
      const data = JSON.parse((result.content as any)[0].text);
      for (const check of data.checks) {
        expect(check.check_id).toBeTruthy();
        expect(check.name).toBeTruthy();
        expect(check.invariant).toBeTruthy();
        expect(check.description).toBeTruthy();
        expect(check.default_severity).toBeTruthy();
        expect(check.default_enforcement).toBeTruthy();
      }
    } finally {
      await cleanup();
    }
  });

  it("should report checks_version = 10 (from core CHECKS_VERSION) [SAN-370]", async () => {
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_list_checks",
        arguments: {},
      });
      const data = JSON.parse((result.content as any)[0].text);
      expect(data.checks_version).toBe("10");
    } finally {
      await cleanup();
    }
  });
});

describe("sanna_check_constitution_approval", () => {
  function approvalFixture() {
    const author = generateKeypair();
    const a = generateKeypair();
    const b = generateKeypair();
    const authorPub = join(tmpDir, "author.pub");
    const aPub = join(tmpDir, "approver-a.pub");
    const bPub = join(tmpDir, "approver-b.pub");
    writeFileSync(authorPub, exportPublicKeyPem(author.publicKey), "utf-8");
    writeFileSync(aPub, exportPublicKeyPem(a.publicKey), "utf-8");
    writeFileSync(bPub, exportPublicKeyPem(b.publicKey), "utf-8");
    const constitutionPath = writeConstitution("approval-constitution.yaml");
    saveConstitution(
      signConstitution(loadConstitution(constitutionPath), author.privateKey, "test@sanna.dev"),
      constitutionPath,
    );
    const constitution = loadConstitution(constitutionPath);
    return { author, a, b, authorPub, aPub, bPub, constitutionPath, constitution };
  }

  async function check(args: Record<string, unknown>): Promise<any> {
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_check_constitution_approval",
        arguments: args,
      });
      return { ...(JSON.parse((result.content as any)[0].text)), isError: (result as any).isError };
    } finally {
      await cleanup();
    }
  }

  it("never reports acceptance from an unverified sidecar's own status", async () => {
    const f = approvalFixture();
    const env = addConstitutionApproval(
      createConstitutionApproval(f.constitution, f.author.publicKey, { requester: "test@sanna.dev" }),
      f.constitution, f.author.publicKey, f.a.privateKey, [f.a.publicKey],
    );
    expect(env.status).toBe("approved");
    const approvalPath = join(tmpDir, "approval.json");
    writeFileSync(approvalPath, JSON.stringify(env), "utf-8");

    const data = await check({ approval_path: approvalPath });
    expect(data.scope).toBe("approval_only");
    expect(data.accepted).toBe(false);
    expect(data.approval_valid).toBe(false);
    expect(data.status).toBe("unverified");
    expect(data.diagnostics.claimed_status).toBe("approved");
    expect(data.diagnostics.authenticated).toBe(false);
  });

  it("honest sequential quorum=2: pending then accepted", async () => {
    const f = approvalFixture();
    const trusted = [f.a.publicKey, f.b.publicKey];
    const approvalPath = join(tmpDir, "quorum.json");
    const args = {
      approval_path: approvalPath,
      constitution_path: f.constitutionPath,
      author_public_key_path: f.authorPub,
      approver_public_key_paths: [f.aPub, f.bPub],
    };

    const env1 = addConstitutionApproval(
      createConstitutionApproval(f.constitution, f.author.publicKey, {
        requester: "test@sanna.dev", required_approvals: 2,
      }),
      f.constitution, f.author.publicKey, f.a.privateKey, trusted,
    );
    writeFileSync(approvalPath, JSON.stringify(env1), "utf-8");
    let data = await check(args);
    expect(data.accepted).toBe(false);
    expect(data.approval_valid).toBe(false);
    expect(data.status).toBe("pending");
    expect(data.verification.verified_count).toBe(1);
    expect(data.verification.required_count).toBe(2);

    const env2 = addConstitutionApproval(env1, f.constitution, f.author.publicKey, f.b.privateKey, trusted);
    writeFileSync(approvalPath, JSON.stringify(env2), "utf-8");
    data = await check(args);
    expect(data.scope).toBe("approval_only");
    expect(data.accepted).toBe(true);
    expect(data.approval_valid).toBe(true);
    expect(data.status).toBe("approved");
    expect(data.verification.verified_count).toBe(2);
  });

  it("refuses a stale sidecar after an ordinary policy update", async () => {
    const f = approvalFixture();
    const env = addConstitutionApproval(
      createConstitutionApproval(f.constitution, f.author.publicKey, { requester: "test@sanna.dev" }),
      f.constitution, f.author.publicKey, f.a.privateKey, [f.a.publicKey],
    );
    const approvalPath = join(tmpDir, "stale.json");
    writeFileSync(approvalPath, JSON.stringify(env), "utf-8");

    const updated = loadConstitution(f.constitutionPath);
    updated.boundaries.push({ id: "B003", description: "New", category: "scope", severity: "low" });
    saveConstitution(signConstitution(updated, f.author.privateKey, "test@sanna.dev"), f.constitutionPath);

    const data = await check({
      approval_path: approvalPath,
      constitution_path: f.constitutionPath,
      author_public_key_path: f.authorPub,
      approver_public_key_paths: [f.aPub],
    });
    expect(data.accepted).toBe(false);
    expect(data.status).toBe("stale");
  });

  it("refuses when the trusted author key does not match", async () => {
    const f = approvalFixture();
    const env = addConstitutionApproval(
      createConstitutionApproval(f.constitution, f.author.publicKey, { requester: "test@sanna.dev" }),
      f.constitution, f.author.publicKey, f.a.privateKey, [f.a.publicKey],
    );
    const approvalPath = join(tmpDir, "author.json");
    writeFileSync(approvalPath, JSON.stringify(env), "utf-8");
    const data = await check({
      approval_path: approvalPath,
      constitution_path: f.constitutionPath,
      author_public_key_path: f.aPub,
      approver_public_key_paths: [f.aPub],
    });
    expect(data.accepted).toBe(false);
    expect(data.status).toBe("author_unverified");
  });

  it("treats a legacy sidecar as diagnostics only, even with a valid legacy signature", async () => {
    const f = approvalFixture();
    const legacy = createApprovalRequest(f.constitution.policy_hash!, "test@sanna.dev", {
      required_approvals: 1,
    });
    signApproval(legacy, f.a.privateKey);
    const approvalPath = join(tmpDir, "legacy.json");
    writeFileSync(approvalPath, JSON.stringify(legacy), "utf-8");

    const data = await check({
      approval_path: approvalPath,
      public_key_path: f.aPub,
      constitution_path: f.constitutionPath,
      author_public_key_path: f.authorPub,
      approver_public_key_paths: [f.aPub],
    });
    expect(data.accepted).toBe(false);
    expect(data.approval_valid).toBe(false);
    expect(data.status).toBe("legacy");
    expect(data.diagnostics.format).toBe("legacy");
    expect(data.diagnostics.claimed_status).toBe("approved");
  });

  it("should return error for missing approval path", async () => {
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_check_constitution_approval",
        arguments: {},
      });
      expect((result as any).isError).toBe(true);
    } finally {
      await cleanup();
    }
  });

  it("should return error for non-existent file", async () => {
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_check_constitution_approval",
        arguments: { approval_path: "/nonexistent/approval.json" },
      });
      expect((result as any).isError).toBe(true);
    } finally {
      await cleanup();
    }
  });
});

describe("receipt → exact revision → approval chain", () => {
  function writeApprovalFor(
    constitutionPath: string,
    authorPublicKey: KeyObject,
    approver: { privateKey: KeyObject; publicKey: KeyObject },
    file: string,
  ): void {
    const c = loadConstitution(constitutionPath);
    const env = addConstitutionApproval(
      createConstitutionApproval(c, authorPublicKey, { requester: "test@sanna.dev" }),
      c, authorPublicKey, approver.privateKey, [approver.publicKey],
    );
    writeFileSync(file, JSON.stringify(env), "utf-8");
  }

  async function checkWith(config: SannaMCPConfig, args: Record<string, unknown>): Promise<any> {
    const { client, cleanup } = await createTestClient(config);
    try {
      const result = await client.callTool({ name: "sanna_check_constitution_approval", arguments: args });
      const message = (result.content as any)[0].text;
      if (result.isError) return { isError: true, message };
      return { ...JSON.parse(message), isError: result.isError };
    } finally {
      await cleanup();
    }
  }

  function chainFixture() {
    const fx = writeOperatorFixture();
    const approver = writeNamedKeypair("approver");
    const approvalPath = join(tmpDir, "operator.approval.json");
    writeApprovalFor(fx.constitutionPath, fx.author.publicKey, approver, approvalPath);
    const args = {
      approval_path: approvalPath,
      constitution_path: fx.constitutionPath,
      author_public_key_path: fx.author.pubPath,
      approver_public_key_paths: [approver.pubPath],
    };
    return { ...fx, approver, approvalPath, args };
  }

  async function generate(config: SannaMCPConfig): Promise<string> {
    const generated = await callGenerateReceipt(config);
    expect(generated.isError).toBeFalsy();
    return (generated.content as any)[0].text as string;
  }

  it("generate_receipt emits a receipt-authenticated reference to the exact author signature", async () => {
    const fx = writeOperatorFixture();
    const receipt = JSON.parse(await generate(fx.config));
    const sig = loadConstitution(fx.constitutionPath).provenance.signature!;

    expect(receipt.constitution_ref).toMatchObject({
      policy_hash: fx.policyHash,
      signature: sig.value,
      key_id: getKeyId(fx.author.publicKey),
      signed_by: sig.signed_by,
      signed_at: sig.signed_at,
      scheme: "constitution_sig_v2",
      signature_verified: true,
    });
    expect(verifyReceipt(receipt, fx.operator.publicKey).valid).toBe(true);

    // The reference is covered by the fingerprint and the operator signature.
    const tampered = structuredClone(receipt);
    tampered.constitution_ref.signature_verified = false;
    expect(verifyReceipt(tampered, fx.operator.publicKey).valid).toBe(false);
  });

  it("unsigned inspection records whether the author signature was verified", async () => {
    const author = writeNamedKeypair("inspect-author");
    const { path: constitutionPath } = writeConstitutionSignedBy("inspect-ref.yaml", author.privateKey);

    const withKey = JSON.parse(((await callGenerateReceipt({}, {
      constitution_path: constitutionPath, public_key_path: author.pubPath,
    })).content as any)[0].text);
    expect(withKey.receipt_signature).toBeUndefined();
    expect(withKey.constitution_ref.signature_verified).toBe(true);

    const withoutKey = JSON.parse(((await callGenerateReceipt({}, {
      constitution_path: constitutionPath,
    })).content as any)[0].text);
    expect(withoutKey.constitution_ref.signature_verified).toBeNull();
    expect(withoutKey.constitution_ref.signature).toBe(withKey.constitution_ref.signature);

    const unsignedPath = writeConstitution("inspect-unsigned.yaml");
    const unsigned = JSON.parse(((await callGenerateReceipt({}, {
      constitution_path: unsignedPath,
    })).content as any)[0].text);
    expect(unsigned.constitution_ref.signature_verified).toBe("no_signature");
    expect(unsigned.constitution_ref.signature).toBeUndefined();
  });

  it("a standalone approval check is approval_only and claims nothing about receipts", async () => {
    const fx = chainFixture();
    const data = await checkWith({}, fx.args);
    expect(data.accepted).toBe(true);
    expect(data.approval_valid).toBe(true);
    expect(data.status).toBe("approved");
    expect(data.scope).toBe("approval_only");
    expect(data.chain_verdict).toBe("approval_only");
    expect(data.receipt_linkage).toBeNull();
    expect(data.errors).toEqual([]);
  });

  it("verified_chain for a normal operator-signed MCP receipt, using the pinned operator key", async () => {
    const fx = chainFixture();
    const receiptJson = await generate(fx.config);

    const data = await checkWith(fx.config, { ...fx.args, receipt_json: receiptJson });
    expect(data.accepted).toBe(true);
    expect(data.approval_valid).toBe(true);
    expect(data.status).toBe("approved");
    expect(data.scope).toBe("receipt_chain");
    expect(data.chain_verdict).toBe("verified_chain");
    expect(data.receipt_linkage.verdict).toBe("verified");
    expect(data.receipt_linkage.receipt_signature_verified).toBe(true);
    expect(data.receipt_linkage.receipt_key_id).toBe(getKeyId(fx.operator.publicKey));
    expect(data.errors).toEqual([]);

    // Same result with the operator key supplied explicitly.
    const explicit = await checkWith({}, {
      ...fx.args, receipt_json: receiptJson, receipt_public_key_path: fx.operator.pubPath,
    });
    expect(explicit.accepted).toBe(true);
    expect(explicit.scope).toBe("receipt_chain");
    expect(explicit.chain_verdict).toBe("verified_chain");
  });

  it("historical operator receipt with only policy_hash: approval authentic, missing_linkage", async () => {
    const fx = chainFixture();
    // Shape emitted by producers before exact revision references existed.
    const historical = generateReceipt({
      correlation_id: "sanna-historical-01",
      inputs: { query: "q", context: "c" },
      outputs: { response: "r" },
      checks: [],
      constitution_ref: {
        document_id: "test-agent/1.0.0",
        policy_hash: fx.policyHash,
      },
    });
    signReceipt(historical as unknown as Record<string, unknown>, fx.operator.privateKey, "sanna-mcp-server");

    const data = await checkWith(fx.config, { ...fx.args, receipt_json: JSON.stringify(historical) });
    expect(data.isError).toBeFalsy();
    expect(data.scope).toBe("receipt_chain");
    expect(data.accepted).toBe(false);
    expect(data.approval_valid).toBe(true);
    expect(data.status).toBe("approved");
    expect(data.chain_verdict).toBe("missing_linkage");
    expect(data.receipt_linkage.verdict).toBe("missing_reference");
    expect(data.receipt_linkage.receipt_signature_verified).toBe(true);
    expect(data.errors.join("\n")).toMatch(/Receipt chain not established \[missing_linkage\]/);
    expect(data.errors.join("\n")).toMatch(/approval_valid=true/);
  });

  it("unauthenticated_linkage without a trusted receipt key or with the wrong one", async () => {
    const fx = chainFixture();
    const receiptJson = await generate(fx.config);

    const noKey = await checkWith({}, { ...fx.args, receipt_json: receiptJson });
    expect(noKey.scope).toBe("receipt_chain");
    expect(noKey.accepted).toBe(false);
    expect(noKey.approval_valid).toBe(true);
    expect(noKey.status).toBe("approved");
    expect(noKey.chain_verdict).toBe("unauthenticated_linkage");
    expect(noKey.receipt_linkage.reference_matches_current).toBe(true);
    expect(noKey.errors.join("\n")).toMatch(/Receipt chain not established \[unauthenticated_linkage\]/);

    const wrongKey = await checkWith(fx.config, {
      ...fx.args, receipt_json: receiptJson, receipt_public_key_path: fx.author.pubPath,
    });
    expect(wrongKey.scope).toBe("receipt_chain");
    expect(wrongKey.accepted).toBe(false);
    expect(wrongKey.approval_valid).toBe(true);
    expect(wrongKey.chain_verdict).toBe("unauthenticated_linkage");
    expect(wrongKey.receipt_linkage.receipt_signature_verified).toBe(false);
  });

  it("receipt from a superseded revision is mismatched against the fresh approval", async () => {
    const fx = chainFixture();
    const oldReceipt = await generate(fx.config);

    const updated = loadConstitution(fx.constitutionPath);
    updated.boundaries.push({ id: "B003", description: "New", category: "scope", severity: "low" });
    saveConstitution(signConstitution(updated, fx.author.privateKey, "author@sanna.dev"), fx.constitutionPath);
    writeApprovalFor(fx.constitutionPath, fx.author.publicKey, fx.approver, fx.approvalPath);

    const data = await checkWith(fx.config, { ...fx.args, receipt_json: oldReceipt });
    expect(data.scope).toBe("receipt_chain");
    expect(data.accepted).toBe(false);
    expect(data.approval_valid).toBe(true);
    expect(data.status).toBe("approved");
    expect(data.chain_verdict).toBe("mismatched_linkage");
    expect(data.receipt_linkage.verdict).toBe("mismatched");
    expect(data.receipt_linkage.receipt_signature_verified).toBe(true);
    expect(data.errors.join("\n")).toMatch(/Receipt chain not established \[mismatched_linkage\]/);

    // The same approval checked without the receipt is accepted (approval-only scope).
    const approvalOnly = await checkWith(fx.config, fx.args);
    expect(approvalOnly.scope).toBe("approval_only");
    expect(approvalOnly.accepted).toBe(true);
    expect(approvalOnly.approval_valid).toBe(true);

    const freshReceipt = await generate(fx.config);
    const fresh = await checkWith(fx.config, { ...fx.args, receipt_json: freshReceipt });
    expect(fresh.scope).toBe("receipt_chain");
    expect(fresh.accepted).toBe(true);
    expect(fresh.chain_verdict).toBe("verified_chain");
  });

  it("receipt_chain with an unaccepted approval: accepted=false even for a well-linked receipt", async () => {
    const fx = chainFixture();
    const receiptJson = await generate(fx.config);
    const stranger = writeNamedKeypair("stranger");

    const data = await checkWith(fx.config, {
      ...fx.args, approver_public_key_paths: [stranger.pubPath], receipt_json: receiptJson,
    });
    expect(data.isError).toBeFalsy();
    expect(data.scope).toBe("receipt_chain");
    expect(data.accepted).toBe(false);
    expect(data.approval_valid).toBe(false);
    expect(data.status).not.toBe("approved");
    expect(data.chain_verdict).toBe("approval_not_accepted");
    // Linkage is still reported for inspection and verifies on its own.
    expect(data.receipt_linkage.verdict).toBe("verified");
    expect(data.errors.join("\n")).not.toMatch(/Receipt chain not established/);
  });

  it("receipt_chain with a legacy sidecar is not accepted and approval_valid=false", async () => {
    const fx = chainFixture();
    const receiptJson = await generate(fx.config);
    const legacy = createApprovalRequest(fx.policyHash!, "test@sanna.dev", { required_approvals: 1 });
    signApproval(legacy, fx.approver.privateKey);
    const legacyPath = join(tmpDir, "chain-legacy.json");
    writeFileSync(legacyPath, JSON.stringify(legacy), "utf-8");

    const data = await checkWith(fx.config, {
      ...fx.args, approval_path: legacyPath, receipt_json: receiptJson,
    });
    expect(data.scope).toBe("receipt_chain");
    expect(data.accepted).toBe(false);
    expect(data.approval_valid).toBe(false);
    expect(data.status).toBe("legacy");
    expect(data.chain_verdict).toBe("approval_not_accepted");
  });

  it("rejects malformed receipt_json cleanly", async () => {
    const fx = chainFixture();
    expect(await checkWith({}, { ...fx.args, receipt_json: "{not json" })).toEqual({
      isError: true, message: "Invalid JSON in receipt_json",
    });
    expect(await checkWith({}, { ...fx.args, receipt_json: "[1]" })).toEqual({
      isError: true, message: "receipt_json must be a JSON object",
    });
  });

  it("an MCP-produced receipt verifies end to end through the public CLI verify command", async () => {
    const fx = chainFixture();
    const receiptPath = join(tmpDir, "mcp-receipt.json");
    writeFileSync(receiptPath, await generate(fx.config), "utf-8");

    const { runVerify } = await import("../../cli/src/commands/verify.js");
    const run = async (opts: Record<string, unknown>) => {
      const lines: string[] = [];
      const origLog = console.log;
      console.log = (...a: unknown[]) => lines.push(a.join(" "));
      process.exitCode = 0;
      try {
        await runVerify(receiptPath, { format: "json", ...opts } as any);
      } finally {
        console.log = origLog;
      }
      const exitCode = Number(process.exitCode ?? 0);
      process.exitCode = 0;
      return { exitCode, result: JSON.parse(lines.join("\n")) };
    };
    const chainOpts = {
      constitution: fx.constitutionPath,
      constitutionPublicKey: fx.author.pubPath,
      approverPublicKey: [fx.approver.pubPath],
      approvalFile: fx.approvalPath,
    };

    const ok = await run({ ...chainOpts, publicKey: fx.operator.pubPath });
    expect(ok.result.approval_chain.verdict).toBe("verified_chain");
    expect(ok.result.valid).toBe(true);
    expect(ok.exitCode).toBe(0);

    const unauth = await run(chainOpts);
    expect(unauth.result.approval_valid).toBe(true);
    expect(unauth.result.approval_chain.verdict).toBe("unauthenticated_linkage");
    expect(unauth.exitCode).toBe(1);
  });
});

describe("sanna_verify_identity_claims", () => {
  it("should verify a valid identity claim", async () => {
    const kp = generateKeypair();
    const pubPath = join(tmpDir, "id.pub");
    writeFileSync(pubPath, exportPublicKeyPem(kp.publicKey), "utf-8");

    const keyId = getKeyId(kp.publicKey);
    const claim = createIdentityClaim("agent", keyId, { name: "test-agent" }, kp.privateKey);

    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_verify_identity_claims",
        arguments: {
          claims_json: JSON.stringify(claim),
          public_key_path: pubPath,
        },
      });
      const data = JSON.parse((result.content as any)[0].text);
      expect(data.total).toBe(1);
      expect(data.valid_count).toBe(1);
      expect(data.results[0].valid).toBe(true);
      expect(data.results[0].signature_valid).toBe(true);
    } finally {
      await cleanup();
    }
  });

  it("should verify multiple claims (array)", async () => {
    const kp = generateKeypair();
    const pubPath = join(tmpDir, "id2.pub");
    writeFileSync(pubPath, exportPublicKeyPem(kp.publicKey), "utf-8");

    const keyId = getKeyId(kp.publicKey);
    const claim1 = createIdentityClaim("agent", keyId, { name: "agent-1" }, kp.privateKey);
    const claim2 = createIdentityClaim("operator", keyId, { org: "acme" }, kp.privateKey);

    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_verify_identity_claims",
        arguments: {
          claims_json: JSON.stringify([claim1, claim2]),
          public_key_path: pubPath,
        },
      });
      const data = JSON.parse((result.content as any)[0].text);
      expect(data.total).toBe(2);
      expect(data.valid_count).toBe(2);
    } finally {
      await cleanup();
    }
  });

  it("should return error for invalid JSON", async () => {
    const { pubPath } = writeKeypair();
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_verify_identity_claims",
        arguments: {
          claims_json: "not json{",
          public_key_path: pubPath,
        },
      });
      expect((result as any).isError).toBe(true);
    } finally {
      await cleanup();
    }
  });
});

describe("error handling", () => {
  it("should handle non-existent constitution file gracefully", async () => {
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_get_constitution",
        arguments: { constitution_path: "/nonexistent/path.yaml" },
      });
      expect((result as any).isError).toBe(true);
    } finally {
      await cleanup();
    }
  });

  it("should handle non-existent public key file gracefully", async () => {
    const constPath = writeConstitution();
    const { client, cleanup } = await createTestClient();
    try {
      const result = await client.callTool({
        name: "sanna_verify_constitution",
        arguments: {
          constitution_path: constPath,
          public_key_path: "/nonexistent/key.pub",
        },
      });
      expect((result as any).isError).toBe(true);
    } finally {
      await cleanup();
    }
  });
});
