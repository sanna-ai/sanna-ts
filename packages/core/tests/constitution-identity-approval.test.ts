/**
 * identity.identity_claims and the embedded `approval` chain on a genuine
 * Python-SDK-authored constitution (tests/fixtures/python-identity-approval):
 * v2 author signature, provider-signed claim, exact-revision approval record
 * whose content_hash covers the signed document (≠ the narrow policy_hash).
 *
 * Contract under test:
 *   - plain load → save keeps every authored field exactly (raw equality) and
 *     the genuine author signature keeps verifying;
 *   - v2 binds identity_claims exactly as persisted, field presence included
 *     (explicit [] / null are bound, as in Python _identity_dict);
 *   - approval evidence is never an author field, and signing refuses before
 *     anything is produced while any real approval record is embedded;
 *   - v1: frozen TS bytes never vouch for claims; a Python-form v1 signature
 *     is trusted with claims only when the crypto check covers them.
 */

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { resolve, join } from "node:path";
import { tmpdir } from "node:os";
import yaml from "js-yaml";
import {
  loadConstitution,
  parseConstitution,
  saveConstitution,
  signConstitution,
  verifyConstitutionSignature,
  computeCanonicalSignableJson,
  validateConstitutionData,
  listV1UnboundControls,
} from "../src/constitution.js";
import { canonicalize } from "../src/hashing.js";
import { generateKeypair, getKeyId, loadPublicKey, sign } from "../src/crypto.js";
import type { Constitution } from "../src/types.js";
import {
  PYTHON_APPROVED_PATH,
  PYTHON_APPROVED_YAML,
  AUTHOR_PUB_PATH,
  PROVIDER_PUB_PATH,
} from "./fixtures/identity-approval.js";

const FIXTURES = resolve(__dirname, "../../../spec/fixtures");
const minimalPath = resolve(FIXTURES, "constitutions/minimal.yaml");
const historicalPub = loadPublicKey(resolve(FIXTURES, "keypairs/test-author.pub"));
const authorPub = loadPublicKey(AUTHOR_PUB_PATH);

type Raw = Record<string, any>;
const source = (): Raw => yaml.load(PYTHON_APPROVED_YAML) as Raw;
const withoutApproval = (): Raw => {
  const d = source();
  delete d.approval;
  return d;
};

let tmpDir: string;
beforeEach(() => {
  tmpDir = mkdtempSync(join(tmpdir(), "sanna-identity-approval-"));
});
afterEach(() => {
  rmSync(tmpDir, { recursive: true, force: true });
});

function writeRaw(data: Raw, name: string): string {
  const path = join(tmpDir, name);
  writeFileSync(path, yaml.dump(data, { lineWidth: -1, noRefs: true }), "utf-8");
  return path;
}

function save(c: Constitution, name: string) {
  const path = join(tmpDir, name);
  saveConstitution(c, path);
  const text = readFileSync(path, "utf-8");
  return { path, text, raw: yaml.load(text) as Raw, reloaded: loadConstitution(path) };
}

const verifiesRaw = (d: Raw, key = authorPub) => verifyConstitutionSignature(loadConstitution(writeRaw(d, "v.yaml")), key);

describe("genuine Python approved constitution", () => {
  it("verifies as authored and survives plain load → save with raw equality", () => {
    const src = source();
    const loaded = loadConstitution(PYTHON_APPROVED_PATH);
    expect(verifyConstitutionSignature(loaded, authorPub)).toBe(true);
    expect(getKeyId(loadPublicKey(PROVIDER_PUB_PATH))).toBe(src.identity.identity_claims[0].public_key_id);
    // Exact-revision approval: not bound to the narrow policy_hash.
    expect(src.approval.records[0].content_hash).not.toBe(src.policy_hash);

    const { raw, text, reloaded } = save(loaded, "saved.yaml");
    for (const key of Object.keys(src)) expect(raw[key], key).toEqual(src[key]);
    // The only addition is the loader's default empty invariants list.
    expect(Object.keys(raw).filter((k) => !(k in src))).toEqual(["invariants"]);
    expect(raw.invariants).toEqual([]);

    expect(verifyConstitutionSignature(reloaded, authorPub)).toBe(true);
    expect(save(reloaded, "again.yaml").text).toBe(text);
  });

  it("signing refuses before producing anything (any version); input untouched", () => {
    // The record's content_hash ≠ policy_hash, so a policy_hash-matching
    // guard would have mistaken this exact approval for history and signed.
    const c = loadConstitution(PYTHON_APPROVED_PATH);
    const before = structuredClone(c);
    const keypair = generateKeypair("re-sign");
    for (const version of [2, 1]) {
      expect(() => signConstitution(c, keypair.privateKey, "signer@example.test", version)).toThrow(
        /Refusing to re-sign: the constitution embeds 1 approval record/,
      );
    }
    expect(c).toEqual(before);
  });

  it("only an explicitly removed or record-free approval block lets signing proceed", () => {
    const keypair = generateKeypair("explicit");
    for (const approval of [undefined, null, { records: [] }]) {
      const c = loadConstitution(PYTHON_APPROVED_PATH);
      if (approval === undefined) delete c.approval;
      else c.approval = approval;
      const { raw, reloaded } = save(signConstitution(c, keypair.privateKey, "signer@example.test"), "s.yaml");
      expect(raw.approval).toEqual(approval);
      expect(raw.identity.identity_claims).toEqual(source().identity.identity_claims);
      expect(verifyConstitutionSignature(reloaded, keypair.publicKey)).toBe(true);
    }
  });

  it("the author signature binds the claims as persisted, never the approval chain", () => {
    const claimTampers: Array<[string, (d: Raw) => void]> = [
      ["credential changed", (d) => { d.identity.identity_claims[0].credential_id = "other"; }],
      ["provider signature changed", (d) => { d.identity.identity_claims[0].signature = d.approval.records[0].approval_signature; }],
      ["extra claim field", (d) => { d.identity.identity_claims[0].expires_at = ""; }],
      ["claim appended", (d) => { d.identity.identity_claims.push({ ...d.identity.identity_claims[0], credential_id: "x" }); }],
      ["claims emptied", (d) => { d.identity.identity_claims = []; }],
      ["claims nulled", (d) => { d.identity.identity_claims = null; }],
      ["claims stripped", (d) => { delete d.identity.identity_claims; }],
    ];
    for (const [name, mutate] of claimTampers) {
      const d = source();
      mutate(d);
      expect(verifiesRaw(d), name).toBe(false);
    }
    const appended = source();
    appended.approval.records.push({ ...appended.approval.records[0], status: "revoked" });
    expect(verifiesRaw(appended)).toBe(true);
    expect(verifiesRaw(withoutApproval())).toBe(true);
    expect("approval" in JSON.parse(computeCanonicalSignableJson(loadConstitution(PYTHON_APPROVED_PATH), 2))).toBe(false);
  });
});

describe("explicit [] / null identity_claims keep field presence", () => {
  it("v2 material carries the authored key and value; save and signature preserve it", () => {
    const keypair = generateKeypair("presence");
    const canonicals = new Set<string>();
    for (const claims of [[], null, undefined]) {
      const d = withoutApproval();
      if (claims === undefined) delete d.identity.identity_claims;
      else d.identity.identity_claims = claims;
      const c = parseConstitution(d);
      expect("identity_claims" in c.identity).toBe(claims !== undefined);
      expect(listV1UnboundControls(c)).not.toContain("identity.identity_claims");

      const identity = JSON.parse(computeCanonicalSignableJson(c, 2)).identity;
      expect("identity_claims" in identity).toBe(claims !== undefined);
      if (claims !== undefined) expect(identity.identity_claims).toEqual(claims);
      canonicals.add(computeCanonicalSignableJson(c, 2));

      const { raw } = save(signConstitution(c, keypair.privateKey, "signer@example.test"), "p.yaml");
      expect("identity_claims" in raw.identity).toBe(claims !== undefined);
      if (claims !== undefined) expect(raw.identity.identity_claims).toEqual(claims);
      expect(verifiesRaw(raw, keypair.publicKey)).toBe(true);

      // Flipping presence breaks the signature.
      const flipped = structuredClone(raw);
      if (claims === undefined) flipped.identity.identity_claims = [];
      else delete flipped.identity.identity_claims;
      expect(verifiesRaw(flipped, keypair.publicKey)).toBe(false);
    }
    expect(canonicals.size).toBe(3);
  });
});

describe("constitution_sig_v1 with identity claims", () => {
  it("frozen guard: historical minimal.yaml verifies; genuine claims injected into it do not", () => {
    const minimal = yaml.load(readFileSync(minimalPath, "utf-8")) as Raw;
    expect(verifiesRaw(minimal, historicalPub)).toBe(true);
    minimal.identity.identity_claims = source().identity.identity_claims;
    expect(verifiesRaw(minimal, historicalPub)).toBe(false);
  });

  it("explicit v1 signing still refuses non-empty claims; input untouched", () => {
    const c = parseConstitution(withoutApproval());
    const before = structuredClone(c);
    expect(() => signConstitution(c, generateKeypair("v1").privateKey, "signer@example.test", 1)).toThrow(
      /constitution_sig_v1 cannot bind.*identity\.identity_claims/,
    );
    expect(c).toEqual(before);
  });

  it("a Python-form v1 signature is trusted with claims only when it covers them", () => {
    const keypair = generateKeypair("python-v1");
    const c = parseConstitution(withoutApproval());
    c.provenance.signature = {
      value: "",
      key_id: keypair.keyId,
      signed_by: "qa-author@example.test",
      signed_at: "2026-11-28T00:00:00+00:00",
      scheme: "constitution_sig_v1",
    };
    const frozen = computeCanonicalSignableJson(c, 1);
    // Python v1 material: frozen v1 form with identity_claims flattened into identity.
    const material = JSON.parse(frozen);
    material.identity.identity_claims = c.identity.identity_claims;

    // Frozen claim-free bytes signed: the claims are unsigned → refused.
    c.provenance.signature.value = sign(Buffer.from(frozen, "utf-8"), keypair.privateKey);
    expect(verifyConstitutionSignature(c, keypair.publicKey)).toBe(false);

    // Claims under the signature → recognized, also after save → reload.
    c.provenance.signature.value = sign(Buffer.from(canonicalize(material), "utf-8"), keypair.privateKey);
    expect(verifyConstitutionSignature(c, keypair.publicKey)).toBe(true);
    const { raw, reloaded } = save(c, "py-v1.yaml");
    expect(verifyConstitutionSignature(reloaded, keypair.publicKey)).toBe(true);

    const tampered = structuredClone(raw);
    tampered.identity.identity_claims[0].credential_id = "other";
    expect(verifiesRaw(tampered, keypair.publicKey)).toBe(false);
    const stripped = structuredClone(raw);
    delete stripped.identity.identity_claims;
    expect(verifiesRaw(stripped, keypair.publicKey)).toBe(false);
  });
});

describe("validation of retained claim / approval structure", () => {
  const errorsFor = (mutate: (d: Raw) => void) => {
    const d = source();
    mutate(d);
    return validateConstitutionData(d);
  };

  it("accepts the genuine fixture and rejects shapes a signature could not bind", () => {
    expect(validateConstitutionData(source())).toEqual([]);
    expect(errorsFor((d) => { d.identity.identity_claims = "garden-tour-qa"; })).toContain(
      "identity.identity_claims must be a list",
    );
    expect(errorsFor((d) => { d.identity.identity_claims = ["garden-tour-qa"]; })).toContain(
      "identity.identity_claims[0] must be an object",
    );
    expect(errorsFor((d) => { d.approval = ["record"]; })).toContain("approval must be an object");
    // Unquoted YAML timestamps load as Date, which canonicalizes to {} and would escape the signature.
    const unquoted = PYTHON_APPROVED_YAML.replace("issued_at: '2026-10-01T00:00:00Z'", "issued_at: 2026-10-01T00:00:00Z");
    const errs = validateConstitutionData(yaml.load(unquoted) as Raw);
    expect(errs.some((e) => e.startsWith("identity.identity_claims[0] contains a non-JSON value"))).toBe(true);
  });
});
