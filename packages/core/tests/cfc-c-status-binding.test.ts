/**
 * CFC-C (spec §2.23.4, §4.6): halt evidence names the cited policy.
 *
 * enforcement.constitution_status_evidence.constitution_policy_hash must equal
 * constitution_ref.policy_hash whenever the evidence is present. Unit tests
 * call checkConstitutionStatusBinding on ordinary objects. Aggregation tests
 * use unsigned receipts from the SDK's own generateReceipt (no signature, no
 * key material) and verifyReceipt without a public key. Mirrors the Python
 * suite sanna tests/test_cfc_c_status_binding.py.
 */

import { describe, it, expect } from "vitest";

import { checkConstitutionStatusBinding, verifyReceipt } from "../src/verifier.js";
import { generateReceipt } from "../src/receipt.js";

const POLICY_A = "a".repeat(64);
const POLICY_B = "b".repeat(64);

// Sentinel for "field absent" (an explicit undefined would trigger defaults).
const ABSENT = Symbol("absent");

function evidence(policyHash: unknown): Record<string, unknown> {
  const e: Record<string, unknown> = {
    version: "1.0.0",
    status_observed: "revoked",
    status_checked_at: "2026-11-29T12:00:00Z",
    status_etag: "etag-1",
  };
  if (policyHash !== ABSENT) e.constitution_policy_hash = policyHash;
  return e;
}

function enforcement(evidenceHash: unknown, withEvidence: boolean): Record<string, unknown> {
  const e: Record<string, unknown> = {
    action: "halted",
    reason: "constitution revoked",
    failed_checks: [],
    enforcement_mode: "halt",
    timestamp: new Date().toISOString(),
  };
  if (withEvidence) {
    e.halt_reason = "constitution_revoked";
    e.constitution_status_evidence = evidence(evidenceHash);
  }
  return e;
}

function minimal(
  refHash: unknown = POLICY_A,
  evidenceHash: unknown = POLICY_A,
  withEvidence = true,
): Record<string, unknown> {
  const r: Record<string, unknown> = { enforcement: enforcement(evidenceHash, withEvidence) };
  if (refHash !== ABSENT) r.constitution_ref = { document_id: "agent/1.0.0", policy_hash: refHash };
  return r;
}

function setEvidence(r: Record<string, unknown>, value: unknown): void {
  (r.enforcement as Record<string, unknown>).constitution_status_evidence = value;
}

describe("checkConstitutionStatusBinding — unit", () => {
  it("passes a matching reference", () => {
    expect(checkConstitutionStatusBinding(minimal())).toEqual({ present: true, errors: [] });
  });

  it("rejects a mismatched reference", () => {
    const out = checkConstitutionStatusBinding(minimal(POLICY_A, POLICY_B));
    expect(out.present).toBe(true);
    expect(out.errors).toHaveLength(1);
    expect(out.errors[0]).toContain("CFC-C");
    expect(out.errors[0]).toContain(POLICY_A);
    expect(out.errors[0]).toContain(POLICY_B);
  });

  it("is out of scope without enforcement", () => {
    expect(checkConstitutionStatusBinding({})).toEqual({ present: false, errors: [] });
    expect(checkConstitutionStatusBinding({ enforcement: null })).toEqual({ present: false, errors: [] });
  });

  it("is out of scope without status evidence (with or without a reference)", () => {
    expect(checkConstitutionStatusBinding(minimal(POLICY_A, POLICY_A, false)))
      .toEqual({ present: false, errors: [] });
    expect(checkConstitutionStatusBinding(minimal(ABSENT, POLICY_A, false)))
      .toEqual({ present: false, errors: [] });
  });

  it("treats null evidence as absent", () => {
    const r = minimal(ABSENT, POLICY_A, false);
    setEvidence(r, null);
    expect(checkConstitutionStatusBinding(r)).toEqual({ present: false, errors: [] });
  });

  it("ignores an inherited (non-own) evidence property", () => {
    const enf = Object.create({ constitution_status_evidence: evidence(POLICY_B) });
    Object.assign(enf, enforcement(POLICY_A, false));
    expect(checkConstitutionStatusBinding({ enforcement: enf }).present).toBe(false);
  });

  it("rejects a missing or null constitution_ref", () => {
    const missing = checkConstitutionStatusBinding(minimal(ABSENT));
    expect(missing.errors).toHaveLength(1);
    expect(missing.errors[0]).toContain("no constitution_ref.policy_hash");

    const r = minimal(ABSENT);
    r.constitution_ref = null;
    expect(checkConstitutionStatusBinding(r).errors).toHaveLength(1);
  });

  it("rejects a reference without, or with a non-string, policy_hash", () => {
    const r = minimal();
    delete (r.constitution_ref as Record<string, unknown>).policy_hash;
    expect(checkConstitutionStatusBinding(r).errors).toHaveLength(1);
    for (const bad of [null, "", 0, [POLICY_A], { h: POLICY_A }]) {
      expect(checkConstitutionStatusBinding(minimal(bad)).errors, String(bad)).toHaveLength(1);
    }
  });

  it("uses exact equality (legacy 16-char and case variants do not match)", () => {
    for (const ref of [POLICY_A.slice(0, 16), "A".repeat(64)]) {
      const out = checkConstitutionStatusBinding(minimal(ref, POLICY_A));
      expect(out.errors).toHaveLength(1);
      expect(out.errors[0]).toContain("does not equal");
    }
  });

  it("rejects a non-object evidence value", () => {
    for (const bad of ["x", 1, [], true]) {
      const r = minimal();
      setEvidence(r, bad);
      const out = checkConstitutionStatusBinding(r);
      expect(out.present).toBe(true);
      expect(out.errors).toHaveLength(1);
      expect(out.errors[0]).toContain("must be an object");
    }
  });

  it("rejects a missing or malformed evidence hash", () => {
    for (const bad of [ABSENT, null, "","A".repeat(64), "a".repeat(63), "a".repeat(65), POLICY_A + "\n", "g".repeat(64), 7]) {
      const out = checkConstitutionStatusBinding(minimal(POLICY_A, bad));
      expect(out.errors, JSON.stringify(bad)).toHaveLength(1);
      expect(out.errors[0]).toContain("missing or malformed");
    }
  });

  it("does not mutate its input", () => {
    const r = minimal(POLICY_A, POLICY_B);
    const before = JSON.stringify(r);
    checkConstitutionStatusBinding(r);
    expect(JSON.stringify(r)).toBe(before);
  });
});

function unsignedReceipt(
  refHash: string | undefined,
  evidenceHash: string,
  withEvidence = true,
): Record<string, unknown> {
  return generateReceipt({
    correlation_id: "cfc-c-test",
    inputs: { query: "cfc-c test" },
    outputs: { response: "halted" },
    checks: [{ check_id: "C1", passed: true, severity: "info", evidence: null }],
    ...(refHash !== undefined
      ? { constitution_ref: { document_id: "agent/1.0.0", policy_hash: refHash } }
      : {}),
    enforcement: enforcement(evidenceHash, withEvidence),
  }) as unknown as Record<string, unknown>;
}

const cfcErrors = (errors: string[]) => errors.filter((e) => e.includes("CFC-C"));

describe("verifyReceipt — CFC-C verdict aggregation", () => {
  it("accepts matching halt evidence", () => {
    const result = verifyReceipt(unsignedReceipt(POLICY_A, POLICY_A));
    expect(result.errors).toEqual([]);
    expect(result.valid).toBe(true);
    expect(result.checks_performed).toContain("constitution_status_binding");
    expect(result.errors_by_check?.constitution_status_binding).toEqual([]);
  });

  it("rejects mismatched halt evidence", () => {
    const result = verifyReceipt(unsignedReceipt(POLICY_A, POLICY_B));
    expect(result.valid).toBe(false);
    expect(cfcErrors(result.errors)).toHaveLength(1);
    expect(result.errors_by_check?.constitution_status_binding).toHaveLength(1);
  });

  it("rejects halt evidence without a constitution_ref", () => {
    const result = verifyReceipt(unsignedReceipt(undefined, POLICY_A));
    expect(result.valid).toBe(false);
    expect(cfcErrors(result.errors)).toHaveLength(1);
  });

  it("leaves a receipt without status evidence unchanged", () => {
    for (const ref of [POLICY_A, undefined]) {
      const result = verifyReceipt(unsignedReceipt(ref, POLICY_A, false));
      expect(result.errors).toEqual([]);
      expect(result.valid).toBe(true);
      expect(result.checks_performed).not.toContain("constitution_status_binding");
      expect(result.errors_by_check).not.toHaveProperty("constitution_status_binding");
    }
  });
});
