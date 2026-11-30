/**
 * Ed25519-only key handling.
 *
 * Every Sanna signature scheme is Pure Ed25519 (spec §5.1) and every key_id
 * is SHA-256 of the raw Ed25519 public key (§5.6). These tests cover an
 * operator who legitimately configures a key of another algorithm (RSA,
 * ECDSA P-256, Ed448, X25519): importing, signing, verifying and admitting
 * such a key must be refused with an actionable message, without breaking
 * the boolean / result-object contracts of the verification APIs, and
 * historical Ed25519 material must keep verifying unchanged.
 */

import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { generateKeyPairSync, createSign, type KeyObject } from "node:crypto";
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import {
  generateKeypair,
  sign,
  verify,
  getKeyId,
  loadPrivateKey,
  loadPublicKey,
  exportPrivateKeyPem,
  exportPublicKeyPem,
  isEd25519Key,
  describeEd25519KeyProblem,
} from "../src/crypto.js";
import { generateReceipt, signReceipt } from "../src/receipt.js";
import { verifyReceipt } from "../src/verifier.js";
import { signConstitution, verifyConstitutionSignature, loadConstitution } from "../src/constitution.js";
import { createIdentityClaim, verifyIdentityClaim, IdentityRegistry } from "../src/identity.js";
import { checkR5TamperEvident } from "../src/aarm.js";
import {
  createConstitutionApproval,
  addConstitutionApproval,
  verifyConstitutionApproval,
  computeConstitutionRevision,
  ConstitutionApprovalError,
} from "../src/approval.js";
import type { Constitution } from "../src/types.js";

const FIXTURES = resolve(__dirname, "../../../spec/fixtures");

// Legitimate, non-Ed25519 keys an operator might already have on hand.
const other = {
  rsa: generateKeyPairSync("rsa", { modulusLength: 2048 }),
  ec: generateKeyPairSync("ec", { namedCurve: "prime256v1" }),
  ed448: generateKeyPairSync("ed448"),
  x25519: generateKeyPairSync("x25519"),
};
const OTHER_ALGS = Object.entries(other) as [string, { privateKey: KeyObject; publicKey: KeyObject }][];

function baseConstitution(): Constitution {
  return {
    schema_version: "1.0.0",
    identity: {
      agent_name: "key-algorithm-agent",
      domain: "testing",
      description: "Key algorithm fixture",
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
    boundaries: [
      { id: "B001", description: "Stay in scope", category: "scope", severity: "medium" },
    ],
    trust_tiers: { autonomous: [], requires_approval: [], prohibited: [] },
    halt_conditions: [],
    invariants: [
      { id: "INV_NO_FABRICATION", rule: "No fabrication", enforcement: "halt", check: null },
    ],
    policy_hash: null,
    authority_boundaries: null,
    cli_permissions: null,
    api_permissions: null,
    trusted_sources: null,
  } as Constitution;
}

function freshReceipt(): Record<string, unknown> {
  return generateReceipt({
    correlation_id: "key-alg-001",
    inputs: { query: "test" },
    outputs: { response: "test" },
    checks: [],
    enforcementSurface: "gateway",
    invariantsScope: "full",
    agent_identity: { agent_session_id: "key-alg-session" },
  }) as unknown as Record<string, unknown>;
}

// ── Classification ───────────────────────────────────────────────────

describe("isEd25519Key / describeEd25519KeyProblem", () => {
  it("accepts both halves of an Ed25519 keypair, honoring the requested kind", () => {
    const kp = generateKeypair();
    expect(isEd25519Key(kp.privateKey)).toBe(true);
    expect(isEd25519Key(kp.publicKey)).toBe(true);
    expect(isEd25519Key(kp.privateKey, "private")).toBe(true);
    expect(isEd25519Key(kp.publicKey, "private")).toBe(false);
    expect(isEd25519Key(kp.publicKey, "public")).toBe(true);
    expect(describeEd25519KeyProblem(kp.publicKey, "private", "Signer")).toMatch(
      /Signer must be an Ed25519 private key, but it is a public key with algorithm 'ed25519'/,
    );
  });

  it.each(OTHER_ALGS)("rejects %s keys with a message naming the algorithm and the fix", (alg, kp) => {
    expect(isEd25519Key(kp.privateKey)).toBe(false);
    expect(isEd25519Key(kp.publicKey)).toBe(false);
    const msg = describeEd25519KeyProblem(kp.publicKey, "public", "Configured key");
    expect(msg).toContain(`algorithm '${alg}'`);
    expect(msg).toContain("Ed25519");
    expect(msg).toContain("sanna keygen");
  });

  it("rejects non-KeyObject values without throwing", () => {
    expect(isEd25519Key(undefined)).toBe(false);
    expect(isEd25519Key("-----BEGIN PUBLIC KEY-----")).toBe(false);
    expect(describeEd25519KeyProblem(null)).toContain("null");
  });
});

// ── Importing ────────────────────────────────────────────────────────

describe("loadPrivateKey / loadPublicKey", () => {
  let dir: string;
  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), "sanna-keyalg-"));
  });
  afterAll(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it.each(OTHER_ALGS)("refuses a %s private key file, naming the file and algorithm", (alg, kp) => {
    const path = join(dir, `${alg}.key`);
    writeFileSync(path, kp.privateKey.export({ type: "pkcs8", format: "pem" }) as string);
    expect(() => loadPrivateKey(path)).toThrow(
      new RegExp(`Private key file '.*${alg}\\.key' must be an Ed25519 private key.*algorithm '${alg}'`),
    );
  });

  it.each(OTHER_ALGS)("refuses a %s public key file, naming the file and algorithm", (alg, kp) => {
    const path = join(dir, `${alg}.pub`);
    writeFileSync(path, kp.publicKey.export({ type: "spki", format: "pem" }) as string);
    expect(() => loadPublicKey(path)).toThrow(
      new RegExp(`Public key file '.*${alg}\\.pub' must be an Ed25519 public key.*algorithm '${alg}'`),
    );
  });

  it("still loads Ed25519 PEM files written by the SDK", () => {
    const kp = generateKeypair();
    const privPath = join(dir, "ed25519.key");
    const pubPath = join(dir, "ed25519.pub");
    writeFileSync(privPath, exportPrivateKeyPem(kp.privateKey));
    writeFileSync(pubPath, exportPublicKeyPem(kp.publicKey));
    expect(getKeyId(loadPrivateKey(privPath))).toBe(kp.keyId);
    expect(getKeyId(loadPublicKey(pubPath))).toBe(kp.keyId);
  });

  it("still loads the cross-SDK spec fixture key with its published key_id", () => {
    const meta = JSON.parse(readFileSync(resolve(FIXTURES, "keypairs/test-author.meta.json"), "utf-8"));
    const pub = loadPublicKey(resolve(FIXTURES, "keypairs/test-author.pub"));
    expect(getKeyId(pub)).toBe(meta.key_id);
  });
});

// ── key_id, sign, verify (direct KeyObject entry points) ─────────────

describe("getKeyId / sign / verify", () => {
  it.each(OTHER_ALGS)("getKeyId refuses %s keys instead of deriving an id", (_alg, kp) => {
    expect(() => getKeyId(kp.publicKey)).toThrow(/must be an Ed25519 key/);
    expect(() => getKeyId(kp.privateKey)).toThrow(/must be an Ed25519 key/);
  });

  it.each(OTHER_ALGS)("sign refuses a %s private key", (_alg, kp) => {
    expect(() => sign(Buffer.from("data"), kp.privateKey)).toThrow(/Signing key must be an Ed25519 private key/);
  });

  it("sign refuses an Ed25519 public key with the same actionable message", () => {
    const kp = generateKeypair();
    expect(() => sign(Buffer.from("data"), kp.publicKey)).toThrow(/Signing key must be an Ed25519 private key/);
  });

  it.each(OTHER_ALGS)("verify returns false (does not throw) for a %s key", (_alg, kp) => {
    const edSig = sign(Buffer.from("data"), generateKeypair().privateKey);
    expect(verify(Buffer.from("data"), edSig, kp.publicKey)).toBe(false);
  });

  it("verify returns false for a signature made by a correctly configured ECDSA key", () => {
    // An operator signing with their ECDSA key does not produce a Sanna signature.
    const signer = createSign("sha256");
    signer.update("data");
    const ecSig = signer.sign(other.ec.privateKey).toString("base64");
    expect(verify(Buffer.from("data"), ecSig, other.ec.publicKey)).toBe(false);
  });

  it("Ed25519 sign/verify (private or public verifying key) is unchanged", () => {
    const kp = generateKeypair();
    const sig = sign(Buffer.from("data"), kp.privateKey);
    expect(verify(Buffer.from("data"), sig, kp.publicKey)).toBe(true);
    expect(verify(Buffer.from("data"), sig, kp.privateKey)).toBe(true);
    expect(getKeyId(kp.privateKey)).toBe(getKeyId(kp.publicKey));
  });

  it("sign/verify still accept Ed25519 PEM key material from untyped callers", () => {
    const kp = generateKeypair();
    const privPem = exportPrivateKeyPem(kp.privateKey);
    const pubPem = exportPublicKeyPem(kp.publicKey);
    const sig = sign(Buffer.from("data"), privPem as unknown as KeyObject);
    expect(verify(Buffer.from("data"), sig, pubPem as unknown as KeyObject)).toBe(true);
    const ecPem = other.ec.privateKey.export({ type: "pkcs8", format: "pem" }) as string;
    expect(() => sign(Buffer.from("data"), ecPem as unknown as KeyObject)).toThrow(/Ed25519/);
  });
});

// ── Receipts ─────────────────────────────────────────────────────────

describe("receipt signing and verification", () => {
  it.each(OTHER_ALGS)("signReceipt refuses a %s key and leaves the receipt unsigned", (_alg, kp) => {
    const receipt = freshReceipt();
    const before = JSON.stringify(receipt);
    expect(() => signReceipt(receipt, kp.privateKey, "operator")).toThrow(
      /Receipt signing key must be an Ed25519 private key/,
    );
    expect(receipt.receipt_signature).toBeUndefined();
    expect(JSON.stringify(receipt)).toBe(before);
  });

  it.each(OTHER_ALGS)("verifyReceipt reports a %s key as an error without throwing", (alg, kp) => {
    const receipt = signReceipt(freshReceipt(), generateKeypair().privateKey, "operator");
    const result = verifyReceipt(receipt, kp.publicKey);
    expect(result.valid).toBe(false);
    expect(result.checks_performed).toContain("signature");
    expect(result.errors.some((e) => e.includes("Ed25519") && e.includes(`'${alg}'`))).toBe(true);
  });

  it("a freshly Ed25519-signed receipt still verifies", () => {
    const kp = generateKeypair();
    const receipt = signReceipt(freshReceipt(), kp.privateKey, "operator");
    expect((receipt.receipt_signature as Record<string, unknown>).key_id).toBe(kp.keyId);
    expect(verifyReceipt(receipt, kp.publicKey).valid).toBe(true);
  });

  it("historical cross-SDK receipt fixtures still verify with the Ed25519 fixture key", () => {
    const pub = loadPublicKey(resolve(FIXTURES, "keypairs/test-author.pub"));
    const receipt = JSON.parse(readFileSync(resolve(FIXTURES, "receipts/full-featured.json"), "utf-8"));
    expect(verifyReceipt(receipt, pub).errors).toEqual([]);
    const wrongAlg = verifyReceipt(receipt, other.ec.publicKey);
    expect(wrongAlg.valid).toBe(false);
  });

  it("AARM R5 fails with the key diagnostic instead of claiming valid signatures", () => {
    const receipt = signReceipt(freshReceipt(), generateKeypair().privateKey, "operator");
    const r5 = checkR5TamperEvident([receipt], other.rsa.publicKey);
    expect(r5.status).toBe("FAIL");
    expect(r5.message).toContain("algorithm 'rsa'");
    const unsignedOnly = checkR5TamperEvident([freshReceipt()], other.rsa.publicKey);
    expect(unsignedOnly.status).toBe("FAIL");
  });

  it("AARM R5 still passes for Ed25519-signed receipts and the matching key", () => {
    const kp = generateKeypair();
    const receipt = signReceipt(freshReceipt(), kp.privateKey, "operator");
    expect(checkR5TamperEvident([receipt], kp.publicKey).status).toBe("PASS");
  });
});

// ── Constitutions ────────────────────────────────────────────────────

describe("constitution signing and verification", () => {
  it.each(OTHER_ALGS)("signConstitution refuses a %s key", (_alg, kp) => {
    expect(() => signConstitution(baseConstitution(), kp.privateKey, "author@sanna.dev")).toThrow(
      /Constitution signing key must be an Ed25519 private key/,
    );
  });

  it.each(OTHER_ALGS)("verifyConstitutionSignature returns false (no throw) for a %s key", (_alg, kp) => {
    const signed = signConstitution(baseConstitution(), generateKeypair().privateKey, "author@sanna.dev");
    expect(verifyConstitutionSignature(signed, kp.publicKey)).toBe(false);
  });

  it("historical Python-signed v1 fixture still verifies with the Ed25519 fixture key", () => {
    const constitution = loadConstitution(resolve(FIXTURES, "constitutions/minimal.yaml"));
    const pub = loadPublicKey(resolve(FIXTURES, "keypairs/test-author.pub"));
    expect(verifyConstitutionSignature(constitution, pub)).toBe(true);
  });
});

// ── Identity claims ──────────────────────────────────────────────────

describe("identity claims", () => {
  it("createIdentityClaim refuses a non-Ed25519 signing key", () => {
    expect(() =>
      createIdentityClaim("agent_identity", "a".repeat(64), { name: "agent" }, other.ec.privateKey),
    ).toThrow(/Identity claim signing key must be an Ed25519 private key/);
  });

  it("verifyIdentityClaim / registry treat a non-Ed25519 key as invalid without throwing", () => {
    const kp = generateKeypair();
    const claim = createIdentityClaim("agent_identity", kp.keyId, { name: "agent" }, kp.privateKey);
    const result = verifyIdentityClaim(claim, other.ed448.publicKey);
    expect(result.valid).toBe(false);
    expect(result.signature_valid).toBe(false);
    expect(new IdentityRegistry().register(claim, other.ed448.publicKey)).toBe(false);
    expect(verifyIdentityClaim(claim, kp.publicKey).valid).toBe(true);
  });
});

// ── Approval key admission ───────────────────────────────────────────

describe("constitution approval key admission", () => {
  function setup() {
    const author = generateKeypair();
    const approver = generateKeypair();
    const constitution = signConstitution(baseConstitution(), author.privateKey, "author@sanna.dev");
    const env = createConstitutionApproval(constitution, author.publicKey, { requester: "alice@sanna.dev" });
    return { author, approver, constitution, env };
  }

  it("a non-Ed25519 trusted author key is refused as author_unverified with the key diagnostic", () => {
    const { constitution } = setup();
    let err: unknown;
    try {
      computeConstitutionRevision(constitution, other.ec.publicKey);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(ConstitutionApprovalError);
    expect((err as ConstitutionApprovalError).code).toBe("author_unverified");
    expect((err as Error).message).toMatch(/Trusted author key must be an Ed25519 key.*'ec'/);
  });

  it("a non-Ed25519 trusted approver key is not admitted: verification is invalid with a diagnostic", () => {
    const { author, approver, constitution, env } = setup();
    const signed = addConstitutionApproval(env, constitution, author.publicKey, approver.privateKey, [approver.publicKey]);
    const v = verifyConstitutionApproval(signed, constitution, author.publicKey, [
      approver.publicKey,
      other.rsa.publicKey,
    ]);
    expect(v.accepted).toBe(false);
    expect(v.state).toBe("invalid");
    expect(v.errors.join(" ")).toMatch(/Trusted approver key #2 must be an Ed25519 key.*'rsa'/);
    // The same envelope is accepted once only Ed25519 keys are configured.
    expect(verifyConstitutionApproval(signed, constitution, author.publicKey, [approver.publicKey]).accepted).toBe(true);
  });

  it("a non-Ed25519 approver signing key is refused as not_eligible before anything is signed", () => {
    const { author, approver, constitution, env } = setup();
    let err: unknown;
    try {
      addConstitutionApproval(env, constitution, author.publicKey, other.ec.privateKey, [approver.publicKey]);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(ConstitutionApprovalError);
    expect((err as ConstitutionApprovalError).code).toBe("not_eligible");
    expect((err as Error).message).toMatch(/Approver signing key must be an Ed25519 private key/);
    expect(env.approvals).toEqual([]);
  });
});
