/**
 * verifyReceiptRevisionLinkage with an incompatible trusted receipt key.
 *
 * A valid non-Ed25519 KeyObject (Ed448) must not raise from key_id
 * derivation. It yields a structured, unauthenticated result with a clear
 * error, no identity attributed to the incompatible key, and linked=false.
 * Ordinary Ed25519 receipt keys keep producing a verified linkage.
 */

import { describe, it, expect } from "vitest";
import { createHash, generateKeyPairSync } from "node:crypto";
import type { KeyObject } from "node:crypto";
import {
  generateKeypair,
  signConstitution,
  generateReceipt,
  signReceipt,
  computeConstitutionRevision,
  verifyReceiptRevisionLinkage,
} from "../src/index.js";
import type { Constitution } from "../src/index.js";

function baseConstitution(): Constitution {
  return {
    schema_version: "1.0.0",
    identity: {
      agent_name: "linkage-key-agent",
      domain: "testing",
      description: "Receipt linkage key fixture",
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

function fixture(editRef: (ref: Record<string, unknown>) => void = () => {}) {
  const author = generateKeypair();
  const operator = generateKeypair();
  const constitution = signConstitution(baseConstitution(), author.privateKey, "author@sanna.dev");
  const revision = computeConstitutionRevision(constitution, author.publicKey);
  const constitutionRef: Record<string, unknown> = {
    document_id: "linkage-key-agent/1.0.0",
    policy_hash: revision.policy_hash,
    signature: constitution.provenance.signature!.value,
    key_id: revision.author_key_id,
    scheme: revision.signature_scheme,
    signature_verified: true,
  };
  editRef(constitutionRef);
  const receipt = generateReceipt({
    correlation_id: "sanna-linkage-key-01",
    inputs: { query: "q", context: "c" },
    outputs: { response: "r" },
    checks: [],
    constitution_ref: constitutionRef,
  }) as unknown as Record<string, unknown>;
  signReceipt(receipt, operator.privateKey, "test");
  return { author, operator, constitution, receipt };
}

/** What a naive key_id derivation would attribute to the incompatible key. */
function naiveKeyId(key: KeyObject): string {
  const der = key.export({ type: "spki", format: "der" });
  return createHash("sha256").update(der.subarray(der.length - 32)).digest("hex");
}

describe("verifyReceiptRevisionLinkage — trusted receipt key type", () => {
  it("ordinary Ed25519 receipt key still yields a verified linkage", () => {
    const { author, operator, constitution, receipt } = fixture();
    const r = verifyReceiptRevisionLinkage(receipt, constitution, author.publicKey, operator.publicKey);
    expect(r.verdict).toBe("verified");
    expect(r.linked).toBe(true);
    expect(r.receipt_signature_verified).toBe(true);
    expect(r.receipt_key_id).toBe(operator.keyId);
    expect(r.errors).toEqual([]);
  });

  for (const which of ["public", "private"] as const) {
    it(`Ed448 ${which} KeyObject returns a structured unauthenticated result instead of throwing`, () => {
      const { author, constitution, receipt } = fixture();
      const ed448 = generateKeyPairSync("ed448");
      const key = which === "public" ? ed448.publicKey : ed448.privateKey;

      let r!: ReturnType<typeof verifyReceiptRevisionLinkage>;
      expect(() => {
        r = verifyReceiptRevisionLinkage(receipt, constitution, author.publicKey, key);
      }).not.toThrow();

      expect(r.verdict).toBe("unauthenticated_reference");
      expect(r.linked).toBe(false);
      expect(r.receipt_signature_verified).toBe(false);
      expect(r.receipt_key_id).toBeNull();
      expect(r.errors.join("\n")).toMatch(/Trusted receipt key must be an Ed25519 key \(got ed448\)/);
      // No identity is attributed to the incompatible key anywhere in the result.
      expect(JSON.stringify(r)).not.toContain(naiveKeyId(ed448.publicKey));
      // The author side is still evaluated independently.
      expect(r.current_revision).not.toBeNull();
    });
  }
});

describe("verifyReceiptRevisionLinkage — classification keys on an actual author signature", () => {
  const rows: Array<{
    name: string;
    edit: (ref: Record<string, unknown>) => void;
    trustReceipt: boolean;
    verdict: string;
    signaturePresent: boolean;
  }> = [
    {
      name: "historical key_id/scheme/signature_verified without signature",
      edit: (ref) => delete ref.signature,
      trustReceipt: true,
      verdict: "missing_reference",
      signaturePresent: false,
    },
    {
      name: "whitespace-only signature",
      edit: (ref) => (ref.signature = " \n\t "),
      trustReceipt: true,
      verdict: "missing_reference",
      signaturePresent: false,
    },
    {
      name: "actual signature naming a different revision, trusted receipt",
      edit: (ref) => (ref.signature = "A".repeat(86) + "=="),
      trustReceipt: true,
      verdict: "mismatched",
      signaturePresent: true,
    },
    {
      name: "actual signature, untrusted receipt",
      edit: () => {},
      trustReceipt: false,
      verdict: "unauthenticated_reference",
      signaturePresent: true,
    },
  ];

  for (const row of rows) {
    it(`${row.name} → ${row.verdict}`, () => {
      const { author, operator, constitution, receipt } = fixture(row.edit);
      const r = verifyReceiptRevisionLinkage(
        receipt,
        constitution,
        author.publicKey,
        row.trustReceipt ? operator.publicKey : null,
      );
      expect(r.receipt_signature_verified).toBe(row.trustReceipt);
      expect(r.verdict).toBe(row.verdict);
      expect(r.linked).toBe(false);
      expect(r.reference?.signature_present).toBe(row.signaturePresent);
    });
  }
});
