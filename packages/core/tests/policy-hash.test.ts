/**
 * Cross-SDK policy_hash for constitutions.
 *
 * Expected hashes come from Python-generated protocol fixtures (the
 * signable-vector files and Python-signed YAML in spec/fixtures), never from
 * this SDK's own hashing code. Legacy documents are built here by replaying
 * the pre-fix TypeScript signing algorithm step by step.
 */
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { resolve, join } from "node:path";
import { tmpdir } from "node:os";
import { createHash, type KeyObject } from "node:crypto";
import {
  loadConstitution,
  parseConstitution,
  saveConstitution,
  signConstitution,
  verifyConstitutionSignature,
  computeConstitutionHash,
  inspectConstitutionPolicyHash,
  constitutionToSignableDict,
  computeCanonicalSignableJson,
} from "../src/constitution.js";
import { generateKeypair, loadPublicKey, getKeyId, sign } from "../src/crypto.js";
import { hashObj } from "../src/hashing.js";
import type { Constitution } from "../src/types.js";

const FIXTURES = resolve(__dirname, "../../../spec/fixtures");

interface Vector {
  id: string;
  input_constitution: Record<string, unknown>;
}
const readVectors = (name: string): Vector[] =>
  (JSON.parse(readFileSync(resolve(FIXTURES, name), "utf-8")) as { vectors: Vector[] }).vectors;

const V1_VECTORS = readVectors("constitution-signable-vectors.json");
const V2_VECTORS = readVectors("constitution-signable-vectors-v2.json");
const ALL_VECTORS = [...V1_VECTORS, ...V2_VECTORS];
const cases = (vs: Vector[]): Array<[string, Vector]> => vs.map((v) => [v.id, v]);

/** Python compute_constitution_hash output recorded in the vector input. */
const pythonHash = (v: Vector): string => v.input_constitution.policy_hash as string;

/** Parse the vector input as an unsigned author would hand it to the SDK. */
function vectorConstitution(v: Vector, policyHash: string | null = null): Constitution {
  const data = structuredClone(v.input_constitution);
  if (policyHash === null) delete data.policy_hash;
  else data.policy_hash = policyHash;
  return parseConstitution(data);
}

// Python-signed spec fixtures, with the literal Python-computed values.
const MINIMAL_PATH = resolve(FIXTURES, "constitutions/minimal.yaml");
const MINIMAL_PY_HASH = "70e5ed9ce2a31c1e25bf9f1b4eadce9174dbb7449d209d3920b870b5a95b0d69";
const TARGETS_PATH = resolve(FIXTURES, "constitutions/with-authority-target.yaml");
const TARGETS_PY_HASH = "5b3e905e32b767e36978bb5c6b70f5842aac0dd3448d62ee433cd81cf48c3b20";
const specPubKey = loadPublicKey(resolve(FIXTURES, "keypairs/test-author.pub"));

/** Base v2 vector variants that differ only outside the policy core (Python: one hash). */
const PY_BASE_CORE_HASH = "356ad926ea9baf7ba83c4f5a1955946d6f34017c8c9acdc4ee81b05ca07e71b6";

/**
 * Replays the pre-fix TypeScript signConstitution: attach the signature block,
 * hash the whole sanitized signable dict (signature metadata and whatever
 * policy_hash the input carried included), then sign the dict carrying it.
 */
function legacyTsSign(
  input: Constitution,
  privateKey: KeyObject,
  signingVersion: number,
  signedAt: string,
  signedBy = "legacy-signer@sanna.dev",
): Constitution {
  const signed = structuredClone(input);
  signed.provenance = {
    ...signed.provenance,
    signature: {
      value: "",
      key_id: getKeyId(privateKey),
      signed_by: signedBy,
      signed_at: signedAt,
      scheme: `constitution_sig_v${signingVersion}`,
    },
  };
  signed.policy_hash = hashObj(constitutionToSignableDict(signed, signingVersion));
  signed.provenance.signature!.value = sign(
    Buffer.from(computeCanonicalSignableJson(signed, signingVersion), "utf-8"),
    privateKey,
  );
  return signed;
}

/** A correctly signed document carrying an arbitrary stored policy_hash. */
function signWithStoredHash(input: Constitution, privateKey: KeyObject, storedHash: string): Constitution {
  const signed = structuredClone(input);
  signed.provenance = {
    ...signed.provenance,
    signature: {
      value: "",
      key_id: getKeyId(privateKey),
      signed_by: "signer@sanna.dev",
      signed_at: "2026-03-04T05:06:07.000Z",
      scheme: "constitution_sig_v2",
    },
  };
  signed.policy_hash = storedHash;
  signed.provenance.signature!.value = sign(
    Buffer.from(computeCanonicalSignableJson(signed, 2), "utf-8"),
    privateKey,
  );
  return signed;
}

// ── Protocol hash matches Python ─────────────────────────────────────

describe("computeConstitutionHash matches Python compute_constitution_hash", () => {
  it("fixtures carry the expected Python vectors", () => {
    expect(V1_VECTORS.length).toBe(5);
    expect(V2_VECTORS.length).toBe(20);
    for (const v of ALL_VECTORS) expect(pythonHash(v)).toMatch(/^[0-9a-f]{64}$/);
  });

  it.each(cases(ALL_VECTORS))("vector %s", (_id, v) => {
    expect(computeConstitutionHash(vectorConstitution(v))).toBe(pythonHash(v));
  });

  it("Python-signed minimal.yaml", () => {
    const c = loadConstitution(MINIMAL_PATH);
    expect(c.policy_hash).toBe(MINIMAL_PY_HASH);
    expect(computeConstitutionHash(c)).toBe(MINIMAL_PY_HASH);
  });

  it("with-authority-target.yaml (five must_escalate target shapes, authored order)", () => {
    const c = loadConstitution(TARGETS_PATH);
    expect(c.policy_hash).toBe(TARGETS_PY_HASH);
    expect(computeConstitutionHash(c)).toBe(TARGETS_PY_HASH);
  });

  it("excludes cli/api permissions, composition and version, as Python does", () => {
    const outsideCore = V2_VECTORS.filter((v) => pythonHash(v) === PY_BASE_CORE_HASH);
    // cli x5, api x4, composition x2, version x1
    expect(outsideCore.length).toBe(12);
    for (const v of outsideCore) expect(computeConstitutionHash(vectorConstitution(v))).toBe(PY_BASE_CORE_HASH);
  });

  it("ignores provenance, the signature block and any stored policy_hash", () => {
    const v = V2_VECTORS[0];
    const base = computeConstitutionHash(vectorConstitution(v));
    const altered = vectorConstitution(v, "f".repeat(64));
    altered.provenance = {
      ...altered.provenance,
      authored_by: "someone-else@sanna.dev",
      approval_date: "2030-01-01",
      signature: { value: "x", key_id: "a".repeat(64), signed_by: "y", signed_at: "2030-01-01T00:00:00Z", scheme: "constitution_sig_v1" },
    };
    expect(computeConstitutionHash(altered)).toBe(base);
  });

  it("changes when a core rule changes", () => {
    const v = V2_VECTORS[0];
    const c = vectorConstitution(v);
    c.boundaries[0].description = "Changed boundary";
    expect(computeConstitutionHash(c)).not.toBe(pythonHash(v));
  });
});

// ── Public signing produces the Python hash ──────────────────────────

describe("signConstitution writes the protocol policy_hash", () => {
  const keyA = generateKeypair("policy-hash-a");
  const keyB = generateKeypair("policy-hash-b");

  it.each(cases(ALL_VECTORS))("v2 signing of vector %s", (_id, v) => {
    const signed = signConstitution(vectorConstitution(v), keyA.privateKey, "signer@sanna.dev");
    expect(signed.policy_hash).toBe(pythonHash(v));
    expect(verifyConstitutionSignature(signed, keyA.publicKey)).toBe(true);
    const info = inspectConstitutionPolicyHash(signed, keyA.publicKey);
    expect(info).toMatchObject({ status: "core", signature_verified: true, legacy: null });
    expect(info.core_policy_hash).toBe(pythonHash(v));
  });

  it.each(cases(V1_VECTORS))("v1 signing of vector %s", (_id, v) => {
    const signed = signConstitution(vectorConstitution(v), keyA.privateKey, "signer@sanna.dev", 1);
    expect(signed.provenance.signature!.scheme).toBe("constitution_sig_v1");
    expect(signed.policy_hash).toBe(pythonHash(v));
    expect(verifyConstitutionSignature(signed, keyA.publicKey)).toBe(true);
  });

  it("is repeatable across signer, key, time, version and any stale input hash", () => {
    const v = V1_VECTORS[0];
    const expected = pythonHash(v);
    const first = signConstitution(vectorConstitution(v), keyA.privateKey, "a@sanna.dev");
    const hashes = [
      first.policy_hash,
      signConstitution(vectorConstitution(v), keyB.privateKey, "b@sanna.dev").policy_hash,
      signConstitution(vectorConstitution(v), keyA.privateKey, "a@sanna.dev", 1).policy_hash,
      signConstitution(vectorConstitution(v, "0".repeat(64)), keyA.privateKey, "a@sanna.dev").policy_hash,
      // Re-sign of an already signed document.
      signConstitution(first, keyB.privateKey, "b@sanna.dev").policy_hash,
      signConstitution(signConstitution(first, keyB.privateKey, "b@sanna.dev"), keyA.privateKey, "c@sanna.dev").policy_hash,
    ];
    for (const h of hashes) expect(h).toBe(expected);
  });

  it("re-signing a Python-signed document keeps the Python hash", () => {
    const resigned = signConstitution(loadConstitution(MINIMAL_PATH), keyA.privateKey, "re@sanna.dev");
    expect(resigned.policy_hash).toBe(MINIMAL_PY_HASH);
    expect(verifyConstitutionSignature(resigned, keyA.publicKey)).toBe(true);
  });

  it("survives save → reload → verify byte-for-byte", () => {
    const dir = mkdtempSync(join(tmpdir(), "sanna-policy-hash-"));
    try {
      const v = V2_VECTORS[V2_VECTORS.length - 1]; // combined_all_features
      const signed = signConstitution(vectorConstitution(v), keyA.privateKey, "signer@sanna.dev");
      const path = join(dir, "c.yaml");
      saveConstitution(signed, path);
      const reloaded = loadConstitution(path);
      expect(reloaded.policy_hash).toBe(pythonHash(v));
      expect(verifyConstitutionSignature(reloaded, keyA.publicKey)).toBe(true);
      expect(inspectConstitutionPolicyHash(reloaded, keyA.publicKey).status).toBe("core");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// ── Python-signed historical document ────────────────────────────────

describe("Python-signed minimal.yaml", () => {
  it("verifies and reports the core hash", () => {
    const c = loadConstitution(MINIMAL_PATH);
    expect(verifyConstitutionSignature(c, specPubKey)).toBe(true);
    expect(inspectConstitutionPolicyHash(c, specPubKey)).toEqual({
      status: "core",
      stored_policy_hash: MINIMAL_PY_HASH,
      core_policy_hash: MINIMAL_PY_HASH,
      signature_verified: true,
      legacy: null,
    });
  });
});

// ── Historical TypeScript-signed documents ───────────────────────────

describe("historical TS signable-form policy_hash", () => {
  const key = generateKeypair("legacy-ts");
  const other = generateKeypair("legacy-other");
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "sanna-legacy-hash-"));
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it.each([1, 2])("first signing (no prior hash), v%i: verifies, reported as legacy scope", (version) => {
    const v = V1_VECTORS[0];
    const legacy = legacyTsSign(vectorConstitution(v), key.privateKey, version, "2026-02-01T00:00:00.000Z");
    expect(legacy.policy_hash).not.toBe(pythonHash(v));

    expect(verifyConstitutionSignature(legacy, key.publicKey)).toBe(true);
    expect(inspectConstitutionPolicyHash(legacy, key.publicKey)).toEqual({
      status: "legacy_ts_signable",
      stored_policy_hash: legacy.policy_hash,
      core_policy_hash: pythonHash(v),
      signature_verified: true,
      legacy: { scope: "ts_signable_form", signing_version: version, prior_policy_hash: "none" },
    });
  });

  it("legacy hash depends on signature metadata; the core hash does not", () => {
    const v = V1_VECTORS[0];
    const a = legacyTsSign(vectorConstitution(v), key.privateKey, 2, "2026-02-01T00:00:00.000Z");
    const b = legacyTsSign(vectorConstitution(v), key.privateKey, 2, "2026-02-02T00:00:00.000Z");
    expect(a.policy_hash).not.toBe(b.policy_hash);
    expect(computeConstitutionHash(a)).toBe(computeConstitutionHash(b));
  });

  it("re-sign of a core-hashed document by the old SDK (prior = core) is recognized", () => {
    const legacy = legacyTsSign(loadConstitution(MINIMAL_PATH), key.privateKey, 1, "2026-02-03T00:00:00.000Z");
    expect(legacy.policy_hash).not.toBe(MINIMAL_PY_HASH);
    expect(verifyConstitutionSignature(legacy, key.publicKey)).toBe(true);
    expect(inspectConstitutionPolicyHash(legacy, key.publicKey).legacy).toEqual({
      scope: "ts_signable_form",
      signing_version: 1,
      prior_policy_hash: "core",
    });
  });

  it("persisted legacy document keeps its stored hash and still verifies after save → reload", () => {
    const v = V2_VECTORS[V2_VECTORS.length - 1];
    const legacy = legacyTsSign(vectorConstitution(v), key.privateKey, 2, "2026-02-04T00:00:00.000Z");
    const path = join(dir, "legacy.yaml");
    saveConstitution(legacy, path);
    const reloaded = loadConstitution(path);
    expect(reloaded.policy_hash).toBe(legacy.policy_hash);
    expect(verifyConstitutionSignature(reloaded, key.publicKey)).toBe(true);
    expect(inspectConstitutionPolicyHash(reloaded, key.publicKey).status).toBe("legacy_ts_signable");
  });

  it("re-signing a legacy document with this SDK migrates it to the core hash", () => {
    const v = V1_VECTORS[0];
    const legacy = legacyTsSign(vectorConstitution(v), key.privateKey, 2, "2026-02-05T00:00:00.000Z");
    const migrated = signConstitution(legacy, key.privateKey, "signer@sanna.dev");
    expect(migrated.policy_hash).toBe(pythonHash(v));
    expect(inspectConstitutionPolicyHash(migrated, key.publicKey).status).toBe("core");
  });

  it("legacy status requires the signature to verify under the supplied key", () => {
    const legacy = legacyTsSign(vectorConstitution(V1_VECTORS[0]), key.privateKey, 2, "2026-02-06T00:00:00.000Z");
    expect(verifyConstitutionSignature(legacy, other.publicKey)).toBe(false);
    expect(inspectConstitutionPolicyHash(legacy, other.publicKey)).toMatchObject({
      status: "unrecognized",
      signature_verified: false,
      legacy: null,
    });

    const tamperedSig = structuredClone(legacy);
    tamperedSig.provenance.signature!.value = sign(Buffer.from("unrelated bytes"), key.privateKey);
    expect(inspectConstitutionPolicyHash(tamperedSig, key.publicKey)).toMatchObject({
      status: "unrecognized",
      signature_verified: false,
    });
  });

  it("documented limit: a legacy re-sign over a previous legacy hash fails closed", () => {
    const v = V1_VECTORS[0];
    const first = legacyTsSign(vectorConstitution(v), key.privateKey, 2, "2026-02-07T00:00:00.000Z");
    const second = legacyTsSign(first, key.privateKey, 2, "2026-02-08T00:00:00.000Z");
    // Ed25519 is valid, but the hash's pre-image depended on a value no longer stored.
    expect(inspectConstitutionPolicyHash(second, key.publicKey)).toMatchObject({
      status: "unrecognized",
      signature_verified: true,
      core_policy_hash: pythonHash(v),
    });
    expect(verifyConstitutionSignature(second, key.publicKey)).toBe(false);
  });
});

// ── Authored list order (Python sorts the hash projection) ───────────

/*
 * Python compute_constitution_hash sorts boundaries, halt_conditions and
 * invariants by id, and each trust-tier list by string (code-point order),
 * before hashing. The authored order below is deliberately unsorted, and the
 * invariant ids / requires_approval entries mix a supplementary-plane
 * character with a U+FFxx character, which UTF-16 code-unit order (JS default
 * sort) places the other way round from Python code-point order.
 */
const B010 = { id: "B010", description: "Third boundary", category: "safety", severity: "critical" };
const B001 = { id: "B001", description: "First boundary", category: "scope", severity: "high" };
const B002 = { id: "B002", description: "Second boundary", category: "confidentiality", severity: "medium" };
const H002 = { id: "H002", trigger: "Second halt", escalate_to: "ops@example.com", severity: "high", enforcement: "warn" };
const H001 = { id: "H001", trigger: "First halt", escalate_to: "ops@example.com", severity: "critical", enforcement: "halt" };
const I_LOCK = { id: "\u{1F512}LOCK", rule: "Lock", enforcement: "warn", check: "sanna.false_certainty" };
const I_LOWER = { id: "inv_lower", rule: "Lower", enforcement: "warn", check: "sanna.unmarked_inference" };
const I_WIDE = { id: "ＩNV_WIDE", rule: "Wide", enforcement: "log", check: "sanna.premature_compression" };
const I_UPPER = { id: "INV_UPPER", rule: "Upper", enforcement: "halt", check: "sanna.context_contradiction" };

function orderDoc(lists: {
  boundaries: object[];
  halt_conditions: object[];
  invariants: object[];
  autonomous: string[];
  requires_approval: string[];
  prohibited: string[];
}): Constitution {
  return parseConstitution({
    sanna_constitution: "1.1.0",
    identity: { agent_name: "order-agent", domain: "testing", description: "Order regression" },
    provenance: {
      authored_by: "author@sanna.dev",
      approved_by: ["author@sanna.dev"],
      approval_date: "2026-11-01",
      approval_method: "review",
    },
    boundaries: lists.boundaries,
    trust_tiers: {
      autonomous: lists.autonomous,
      requires_approval: lists.requires_approval,
      prohibited: lists.prohibited,
    },
    halt_conditions: lists.halt_conditions,
    invariants: lists.invariants,
  });
}

const AUTHORED_LISTS = {
  boundaries: [B010, B001, B002],
  halt_conditions: [H002, H001],
  invariants: [I_LOCK, I_LOWER, I_WIDE, I_UPPER],
  autonomous: ["search_*", "Read_*", "list_*"],
  requires_approval: ["\u{1F4E7}_send", "ｗrite_*", "delete_*"],
  prohibited: ["shell_*", "*_credential*"],
};
const SORTED_LISTS = {
  boundaries: [B001, B002, B010],
  halt_conditions: [H001, H002],
  invariants: [I_UPPER, I_LOWER, I_WIDE, I_LOCK],
  autonomous: ["Read_*", "list_*", "search_*"],
  requires_approval: ["delete_*", "ｗrite_*", "\u{1F4E7}_send"],
  prohibited: ["*_credential*", "shell_*"],
};
const REVERSED_LISTS = {
  boundaries: [B010, B002, B001],
  halt_conditions: [H002, H001],
  invariants: [I_LOCK, I_WIDE, I_LOWER, I_UPPER],
  autonomous: ["search_*", "list_*", "Read_*"],
  requires_approval: ["\u{1F4E7}_send", "ｗrite_*", "delete_*"],
  prohibited: ["shell_*", "*_credential*"],
};

/**
 * The Python projection written out by hand as canonical JSON (keys sorted,
 * no whitespace, raw UTF-8), lists in Python sorted order, then SHA-256'd
 * directly. Uses no SDK hashing, canonicalization, projection or sort code.
 */
const ORDER_EXPECTED_CANONICAL =
  '{"boundaries":[' +
  '{"category":"scope","description":"First boundary","id":"B001","severity":"high"},' +
  '{"category":"confidentiality","description":"Second boundary","id":"B002","severity":"medium"},' +
  '{"category":"safety","description":"Third boundary","id":"B010","severity":"critical"}],' +
  '"halt_conditions":[' +
  '{"enforcement":"halt","escalate_to":"ops@example.com","id":"H001","severity":"critical","trigger":"First halt"},' +
  '{"enforcement":"warn","escalate_to":"ops@example.com","id":"H002","severity":"high","trigger":"Second halt"}],' +
  '"identity":{"agent_name":"order-agent","description":"Order regression","domain":"testing"},' +
  '"invariants":[' +
  '{"check":"sanna.context_contradiction","enforcement":"halt","id":"INV_UPPER","rule":"Upper"},' +
  '{"check":"sanna.unmarked_inference","enforcement":"warn","id":"inv_lower","rule":"Lower"},' +
  '{"check":"sanna.premature_compression","enforcement":"log","id":"ＩNV_WIDE","rule":"Wide"},' +
  '{"check":"sanna.false_certainty","enforcement":"warn","id":"\u{1F512}LOCK","rule":"Lock"}],' +
  '"trust_tiers":{' +
  '"autonomous":["Read_*","list_*","search_*"],' +
  '"prohibited":["*_credential*","shell_*"],' +
  '"requires_approval":["delete_*","ｗrite_*","\u{1F4E7}_send"]}}';
const ORDER_EXPECTED_HASH = createHash("sha256").update(ORDER_EXPECTED_CANONICAL, "utf-8").digest("hex");

/** Replays the pre-fix projection: v2 policy-core fields in authored order. */
function authoredOrderProjectionHash(c: Constitution): string {
  const v2 = constitutionToSignableDict(c, 2);
  const core: Record<string, unknown> = {};
  for (const f of ["identity", "boundaries", "trust_tiers", "halt_conditions", "invariants"]) core[f] = v2[f];
  return hashObj(core);
}

describe("policy_hash projection sorts authored lists as Python does", () => {
  const key = generateKeypair("order");

  it("fixture discriminates code-point order from UTF-16 order", () => {
    // JS default sort would put the supplementary-plane entries first.
    expect([...AUTHORED_LISTS.requires_approval].sort()).not.toEqual(SORTED_LISTS.requires_approval);
    expect([I_LOCK.id, I_WIDE.id].sort()).toEqual([I_LOCK.id, I_WIDE.id]);
    expect(SORTED_LISTS.invariants.map((i) => i.id).indexOf(I_WIDE.id)).toBeLessThan(
      SORTED_LISTS.invariants.map((i) => i.id).indexOf(I_LOCK.id),
    );
  });

  it("unsorted authored lists hash to the independently computed Python value", () => {
    expect(computeConstitutionHash(orderDoc(AUTHORED_LISTS))).toBe(ORDER_EXPECTED_HASH);
  });

  it("hash is independent of authored order", () => {
    expect(computeConstitutionHash(orderDoc(SORTED_LISTS))).toBe(ORDER_EXPECTED_HASH);
    expect(computeConstitutionHash(orderDoc(REVERSED_LISTS))).toBe(ORDER_EXPECTED_HASH);
  });

  it("the pre-fix authored-order projection differs (regression is real)", () => {
    expect(authoredOrderProjectionHash(orderDoc(AUTHORED_LISTS))).not.toBe(ORDER_EXPECTED_HASH);
  });

  it("signature material keeps authored order", () => {
    const authored = orderDoc(AUTHORED_LISTS);
    const sorted = orderDoc(SORTED_LISTS);
    for (const version of [1, 2]) {
      const a = computeCanonicalSignableJson(authored, version);
      expect(a).not.toBe(computeCanonicalSignableJson(sorted, version));
      expect(a.indexOf('"B010"')).toBeLessThan(a.indexOf('"B001"'));
      expect(a.indexOf('"H002"')).toBeLessThan(a.indexOf('"H001"'));
      expect(a.indexOf(I_LOCK.id)).toBeLessThan(a.indexOf('"INV_UPPER"'));
      expect(a).toContain('"autonomous":["search_*","Read_*","list_*"]');
      expect(a).toContain('"prohibited":["shell_*","*_credential*"]');
      expect(a).toContain(`"requires_approval":["\u{1F4E7}_send","ｗrite_*","delete_*"]`);
    }
    // The signable dict itself is not reordered by hashing.
    computeConstitutionHash(authored);
    expect(authored.boundaries.map((b) => b.id)).toEqual(["B010", "B001", "B002"]);
    expect(authored.trust_tiers.autonomous).toEqual(AUTHORED_LISTS.autonomous);
  });

  it.each([1, 2])("sign v%i, re-sign and save → reload keep the hash and authored order", (version) => {
    const dir = mkdtempSync(join(tmpdir(), "sanna-order-hash-"));
    try {
      const signed = signConstitution(orderDoc(AUTHORED_LISTS), key.privateKey, "signer@sanna.dev", version);
      expect(signed.policy_hash).toBe(ORDER_EXPECTED_HASH);
      expect(verifyConstitutionSignature(signed, key.publicKey)).toBe(true);
      expect(inspectConstitutionPolicyHash(signed, key.publicKey).status).toBe("core");

      const resigned = signConstitution(signed, key.privateKey, "re@sanna.dev");
      expect(resigned.policy_hash).toBe(ORDER_EXPECTED_HASH);
      expect(verifyConstitutionSignature(resigned, key.publicKey)).toBe(true);

      const path = join(dir, "order.yaml");
      saveConstitution(signed, path);
      const reloaded = loadConstitution(path);
      expect(reloaded.boundaries.map((b) => b.id)).toEqual(["B010", "B001", "B002"]);
      expect(reloaded.invariants.map((i) => i.id)).toEqual(AUTHORED_LISTS.invariants.map((i) => i.id));
      expect(reloaded.trust_tiers.requires_approval).toEqual(AUTHORED_LISTS.requires_approval);
      expect(reloaded.policy_hash).toBe(ORDER_EXPECTED_HASH);
      expect(verifyConstitutionSignature(reloaded, key.publicKey)).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("authentic historical TS documents with unsorted lists still verify and upgrade", () => {
    const first = legacyTsSign(orderDoc(AUTHORED_LISTS), key.privateKey, 2, "2026-02-09T00:00:00.000Z");
    expect(verifyConstitutionSignature(first, key.publicKey)).toBe(true);
    expect(inspectConstitutionPolicyHash(first, key.publicKey)).toMatchObject({
      status: "legacy_ts_signable",
      core_policy_hash: ORDER_EXPECTED_HASH,
      legacy: { scope: "ts_signable_form", signing_version: 2, prior_policy_hash: "none" },
    });

    // Old SDK re-signing a document that carried the (sorted) protocol hash,
    // e.g. a Python-signed one.
    const withCorePrior = legacyTsSign(
      { ...orderDoc(AUTHORED_LISTS), policy_hash: ORDER_EXPECTED_HASH },
      key.privateKey,
      1,
      "2026-02-10T00:00:00.000Z",
    );
    expect(verifyConstitutionSignature(withCorePrior, key.publicKey)).toBe(true);
    expect(inspectConstitutionPolicyHash(withCorePrior, key.publicKey).legacy).toEqual({
      scope: "ts_signable_form",
      signing_version: 1,
      prior_policy_hash: "core",
    });

    const upgraded = signConstitution(first, key.privateKey, "signer@sanna.dev");
    expect(upgraded.policy_hash).toBe(ORDER_EXPECTED_HASH);
    expect(inspectConstitutionPolicyHash(upgraded, key.publicKey).status).toBe("core");
  });

  it("a validly signed authored-order (unsorted) projection hash is rejected", () => {
    const doc = orderDoc(AUTHORED_LISTS);
    const unsortedHash = authoredOrderProjectionHash(doc);
    const signed = signWithStoredHash(doc, key.privateKey, unsortedHash);
    expect(inspectConstitutionPolicyHash(signed, key.publicKey)).toMatchObject({
      status: "unrecognized",
      signature_verified: true,
      core_policy_hash: ORDER_EXPECTED_HASH,
    });
    expect(verifyConstitutionSignature(signed, key.publicKey)).toBe(false);

    const accepted = signWithStoredHash(doc, key.privateKey, ORDER_EXPECTED_HASH);
    expect(verifyConstitutionSignature(accepted, key.publicKey)).toBe(true);
  });
});

// ── Fabricated / mismatched hashes ───────────────────────────────────

describe("stored policy_hash must describe the signed content", () => {
  const key = generateKeypair("fabricated");

  it("validly signed but fabricated policy_hash is rejected", () => {
    const signed = signWithStoredHash(vectorConstitution(V1_VECTORS[0]), key.privateKey, "ab".repeat(32));
    expect(inspectConstitutionPolicyHash(signed, key.publicKey)).toMatchObject({
      status: "unrecognized",
      signature_verified: true,
    });
    expect(verifyConstitutionSignature(signed, key.publicKey)).toBe(false);
  });

  it("validly signed policy_hash of different content is rejected", () => {
    const signed = signWithStoredHash(vectorConstitution(V1_VECTORS[0]), key.privateKey, pythonHash(V1_VECTORS[1]));
    expect(verifyConstitutionSignature(signed, key.publicKey)).toBe(false);
  });

  it("validly signed core hash computed independently is accepted", () => {
    const v = V2_VECTORS[0];
    const signed = signWithStoredHash(vectorConstitution(v), key.privateKey, pythonHash(v));
    expect(verifyConstitutionSignature(signed, key.publicKey)).toBe(true);
  });

  it("editing a core rule and re-signing only the bytes (keeping the old hash) is rejected", () => {
    const v = V2_VECTORS[0];
    const edited = vectorConstitution(v);
    edited.boundaries[0].description = "Silently widened";
    const signed = signWithStoredHash(edited, key.privateKey, pythonHash(v));
    expect(verifyConstitutionSignature(signed, key.publicKey)).toBe(false);
  });
});
