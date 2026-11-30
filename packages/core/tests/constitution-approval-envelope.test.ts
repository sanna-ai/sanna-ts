/**
 * Revision-bound constitution approval envelopes (v2).
 *
 * Defensive regression coverage: an approval sidecar must only be accepted
 * when the constitution author is verified with a trusted key supplied
 * independently of the document, the sidecar is bound to the exact current
 * author-signed revision, its terms (quorum, expiry, requester, revision) are
 * authenticated by every approval, and the quorum is met by distinct trusted
 * approver keys inside a valid, unexpired window. Legacy sidecars are
 * diagnostics only.
 */

import { describe, it, expect } from "vitest";
import type { KeyObject } from "node:crypto";
import {
  generateKeypair,
  signConstitution,
  createApprovalRequest,
  signApproval,
  createConstitutionApproval,
  addConstitutionApproval,
  verifyConstitutionApproval,
  computeConstitutionRevision,
  inspectApprovalSidecar,
  APPROVAL_ENVELOPE_FORMAT,
  APPROVAL_ENVELOPE_VERSION,
} from "../src/index.js";
import type { Constitution, ConstitutionApprovalEnvelope } from "../src/index.js";

function baseConstitution(): Constitution {
  return {
    schema_version: "1.0.0",
    identity: {
      agent_name: "approval-envelope-agent",
      domain: "testing",
      description: "Approval envelope fixture",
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

function setup() {
  const author = generateKeypair();
  const a = generateKeypair();
  const b = generateKeypair();
  const outsider = generateKeypair();
  const constitution = signConstitution(baseConstitution(), author.privateKey, "author@sanna.dev");
  const trusted: KeyObject[] = [a.publicKey, b.publicKey];
  return { author, a, b, outsider, constitution, trusted };
}

function clone<T>(v: T): T {
  return JSON.parse(JSON.stringify(v)) as T;
}

describe("constitution approval envelope — honest flow", () => {
  it("creates a versioned, domain-separated envelope bound to the current revision", () => {
    const { author, constitution } = setup();
    const env = createConstitutionApproval(constitution, author.publicKey, {
      requester: "alice@sanna.dev",
      required_approvals: 2,
    });
    expect(env.format).toBe(APPROVAL_ENVELOPE_FORMAT);
    expect(env.version).toBe(APPROVAL_ENVELOPE_VERSION);
    expect(env.terms.required_approvals).toBe(2);
    expect(env.terms.requester).toBe("alice@sanna.dev");
    expect(env.terms.revision).toEqual(computeConstitutionRevision(constitution, author.publicKey));
    // The narrow protocol policy_hash is preserved as-is, not replaced.
    expect(env.terms.revision.policy_hash).toBe(constitution.policy_hash);
    expect(env.terms.revision.revision_digest).toMatch(/^[0-9a-f]{64}$/);
    expect(env.approvals).toEqual([]);
  });

  it("honest sequential quorum=2: first is pending, second is accepted", () => {
    const { author, a, b, constitution, trusted } = setup();
    const env0 = createConstitutionApproval(constitution, author.publicKey, {
      requester: "alice@sanna.dev",
      required_approvals: 2,
    });

    const env1 = addConstitutionApproval(env0, constitution, author.publicKey, a.privateKey, trusted);
    const v1 = verifyConstitutionApproval(env1, constitution, author.publicKey, trusted);
    expect(v1.accepted).toBe(false);
    expect(v1.state).toBe("pending");
    expect(v1.verified_count).toBe(1);
    expect(env1.status).toBe("pending");

    const env2 = addConstitutionApproval(env1, constitution, author.publicKey, b.privateKey, trusted);
    const v2 = verifyConstitutionApproval(env2, constitution, author.publicKey, trusted);
    expect(v2.accepted).toBe(true);
    expect(v2.state).toBe("approved");
    expect(v2.verified_count).toBe(2);
    expect(new Set(v2.verified_key_ids)).toEqual(new Set([a.keyId, b.keyId]));
    expect(env2.status).toBe("approved");
  });

  it("survives a JSON round-trip (sidecar persistence)", () => {
    const { author, a, constitution, trusted } = setup();
    const env = addConstitutionApproval(
      createConstitutionApproval(constitution, author.publicKey, { requester: "r" }),
      constitution, author.publicKey, a.privateKey, trusted,
    );
    const v = verifyConstitutionApproval(clone(env), constitution, author.publicKey, trusted);
    expect(v.accepted).toBe(true);
  });

  it("does not mutate the input envelope (retry-safe)", () => {
    const { author, a, constitution, trusted } = setup();
    const env0 = createConstitutionApproval(constitution, author.publicKey, {
      requester: "r", required_approvals: 2,
    });
    const snapshot = clone(env0);
    addConstitutionApproval(env0, constitution, author.publicKey, a.privateKey, trusted);
    expect(env0).toEqual(snapshot);
  });
});

describe("constitution approval envelope — author verification", () => {
  it("refuses to create when the trusted author key does not match", () => {
    const { constitution, outsider } = setup();
    expect(() =>
      createConstitutionApproval(constitution, outsider.publicKey, { requester: "r" }),
    ).toThrow(/author/i);
  });

  it("requires a v2 author signature and gives re-sign guidance for v1", () => {
    const { author, a, trusted } = setup();
    // v1's signed form does not cover every authored field, so it cannot
    // anchor an exact-revision approval.
    const v1 = signConstitution(baseConstitution(), author.privateKey, "author@sanna.dev", 1);
    expect(v1.provenance.signature!.scheme).toBe("constitution_sig_v1");
    expect(() =>
      createConstitutionApproval(v1, author.publicKey, { requester: "r" }),
    ).toThrow(/constitution_sig_v2[\s\S]*sanna sign/);
    expect(() => computeConstitutionRevision(v1, author.publicKey)).toThrow(/re-sign/i);

    // An envelope for the v2 re-signed document is not accepted against v1.
    const v2 = signConstitution(structuredClone(v1), author.privateKey, "author@sanna.dev");
    const env = addConstitutionApproval(
      createConstitutionApproval(v2, author.publicKey, { requester: "r" }),
      v2, author.publicKey, a.privateKey, trusted,
    );
    expect(verifyConstitutionApproval(env, v2, author.publicKey, trusted).accepted).toBe(true);
    const onV1 = verifyConstitutionApproval(env, v1, author.publicKey, trusted);
    expect(onV1.accepted).toBe(false);
    expect(onV1.state).toBe("author_unverified");
    expect(onV1.errors.join(" ")).toMatch(/sanna sign/);
  });

  it("refuses an unsigned constitution", () => {
    const { author } = setup();
    expect(() =>
      createConstitutionApproval(baseConstitution(), author.publicKey, { requester: "r" }),
    ).toThrow(/sign/i);
  });

  it("does not trust the document's self-declared author key", () => {
    const { author, a, outsider, constitution, trusted } = setup();
    const env = addConstitutionApproval(
      createConstitutionApproval(constitution, author.publicKey, { requester: "r" }),
      constitution, author.publicKey, a.privateKey, trusted,
    );
    // Attacker edits the policy and re-signs it with their own key.
    const forged = structuredClone(constitution);
    forged.boundaries[0].description = "Anything goes";
    const reSigned = signConstitution(forged, outsider.privateKey, "author@sanna.dev");

    const v = verifyConstitutionApproval(env, reSigned, author.publicKey, trusted);
    expect(v.accepted).toBe(false);
    expect(v.state).toBe("author_unverified");

    // Even if the verifier is tricked into using the attacker's key, the
    // sidecar is bound to the original revision and is stale.
    const v2 = verifyConstitutionApproval(env, reSigned, outsider.publicKey, trusted);
    expect(v2.accepted).toBe(false);
    expect(v2.state).toBe("stale");
  });

  it("rejects a tampered constitution whose author signature no longer verifies", () => {
    const { author, a, constitution, trusted } = setup();
    const env = addConstitutionApproval(
      createConstitutionApproval(constitution, author.publicKey, { requester: "r" }),
      constitution, author.publicKey, a.privateKey, trusted,
    );
    const tampered = structuredClone(constitution);
    tampered.boundaries[0].description = "Tampered";
    const v = verifyConstitutionApproval(env, tampered, author.publicKey, trusted);
    expect(v.accepted).toBe(false);
    expect(v.state).toBe("author_unverified");
  });
});

describe("constitution approval envelope — revision binding", () => {
  it("an ordinary policy update requires fresh approval", () => {
    const { author, a, constitution, trusted } = setup();
    const env = addConstitutionApproval(
      createConstitutionApproval(constitution, author.publicKey, { requester: "r" }),
      constitution, author.publicKey, a.privateKey, trusted,
    );
    expect(verifyConstitutionApproval(env, constitution, author.publicKey, trusted).accepted).toBe(true);

    const updated = structuredClone(constitution);
    updated.boundaries.push({ id: "B002", description: "New rule", category: "scope", severity: "low" });
    const reSigned = signConstitution(updated, author.privateKey, "author@sanna.dev");

    const v = verifyConstitutionApproval(env, reSigned, author.publicKey, trusted);
    expect(v.accepted).toBe(false);
    expect(v.state).toBe("stale");
    expect(v.revision_matches).toBe(false);

    expect(() =>
      addConstitutionApproval(env, reSigned, author.publicKey, a.privateKey, trusted),
    ).toThrow(/stale/i);

    const fresh = addConstitutionApproval(
      createConstitutionApproval(reSigned, author.publicKey, { requester: "r" }),
      reSigned, author.publicKey, a.privateKey, trusted,
    );
    expect(verifyConstitutionApproval(fresh, reSigned, author.publicKey, trusted).accepted).toBe(true);
  });

  it("re-signing identical policy under new signature metadata is a distinct revision", () => {
    const { author, a, constitution, trusted } = setup();
    const env = addConstitutionApproval(
      createConstitutionApproval(constitution, author.publicKey, { requester: "r" }),
      constitution, author.publicKey, a.privateKey, trusted,
    );
    const again = signConstitution(structuredClone(constitution), author.privateKey, "release-bot@sanna.dev");
    expect(again.policy_hash).not.toBeNull();
    const v = verifyConstitutionApproval(env, again, author.publicKey, trusted);
    expect(v.state).toBe("stale");
  });

  it("a forged revision block in the terms does not verify", () => {
    const { author, a, constitution, trusted } = setup();
    const env = addConstitutionApproval(
      createConstitutionApproval(constitution, author.publicKey, { requester: "r" }),
      constitution, author.publicKey, a.privateKey, trusted,
    );
    const updated = structuredClone(constitution);
    updated.boundaries[0].description = "Changed";
    const reSigned = signConstitution(updated, author.privateKey, "author@sanna.dev");

    // Attacker rewrites the revision block to the new revision without re-approval.
    const forged = clone(env);
    forged.terms.revision = computeConstitutionRevision(reSigned, author.publicKey);
    const v = verifyConstitutionApproval(forged, reSigned, author.publicKey, trusted);
    expect(v.accepted).toBe(false);
    expect(v.state).toBe("invalid");
  });
});

describe("constitution approval envelope — authenticated terms", () => {
  function pendingTwo() {
    const s = setup();
    const env = addConstitutionApproval(
      createConstitutionApproval(s.constitution, s.author.publicKey, {
        requester: "alice@sanna.dev", required_approvals: 2,
      }),
      s.constitution, s.author.publicKey, s.a.privateKey, s.trusted,
    );
    return { ...s, env };
  }

  it("lowering the quorum after signing invalidates the approval", () => {
    const { author, constitution, trusted, env } = pendingTwo();
    const forged = clone(env);
    forged.terms.required_approvals = 1;
    const v = verifyConstitutionApproval(forged, constitution, author.publicKey, trusted);
    expect(v.accepted).toBe(false);
    expect(v.state).toBe("invalid");
  });

  it("changing the requester invalidates the approval", () => {
    const { author, constitution, trusted, env } = pendingTwo();
    const forged = clone(env);
    forged.terms.requester = "mallory@sanna.dev";
    forged.terms.required_approvals = 1;
    expect(verifyConstitutionApproval(forged, constitution, author.publicKey, trusted).state).toBe("invalid");
  });

  it("extending the expiry invalidates the approval", () => {
    const { author, constitution, trusted, env } = pendingTwo();
    const forged = clone(env);
    forged.terms.expires_at = "2099-01-01T00:00:00.000Z";
    forged.terms.required_approvals = 1;
    expect(verifyConstitutionApproval(forged, constitution, author.publicKey, trusted).state).toBe("invalid");
  });

  it("a self-asserted status field is never trusted", () => {
    const { author, constitution, trusted, env } = pendingTwo();
    const forged = clone(env);
    forged.status = "approved";
    const v = verifyConstitutionApproval(forged, constitution, author.publicKey, trusted);
    expect(v.accepted).toBe(false);
    expect(v.state).toBe("pending");
  });

  it("legacy-format signatures cannot be transplanted (domain separation)", () => {
    const { author, a, constitution, trusted } = setup();
    const env = createConstitutionApproval(constitution, author.publicKey, { requester: "r" });
    const legacy = createApprovalRequest(constitution.policy_hash!, "r");
    legacy.id = env.terms.request_id;
    signApproval(legacy, a.privateKey);
    const forged = clone(env);
    forged.approvals = [{
      approver_key_id: a.keyId,
      approved_at: legacy.approvals[0].approved_at,
      signature: legacy.approvals[0].signature,
    }];
    const v = verifyConstitutionApproval(forged, constitution, author.publicKey, trusted);
    expect(v.accepted).toBe(false);
    expect(v.state).toBe("invalid");
  });
});

describe("constitution approval envelope — distinct eligible trusted keys", () => {
  it("refuses a duplicate approval from the same key", () => {
    const { author, a, constitution, trusted } = setup();
    const env1 = addConstitutionApproval(
      createConstitutionApproval(constitution, author.publicKey, { requester: "r", required_approvals: 2 }),
      constitution, author.publicKey, a.privateKey, trusted,
    );
    expect(() =>
      addConstitutionApproval(env1, constitution, author.publicKey, a.privateKey, trusted),
    ).toThrow(/already/i);
  });

  it("a duplicated approval entry never counts twice", () => {
    const { author, a, constitution, trusted } = setup();
    const env1 = addConstitutionApproval(
      createConstitutionApproval(constitution, author.publicKey, { requester: "r", required_approvals: 2 }),
      constitution, author.publicKey, a.privateKey, trusted,
    );
    const forged = clone(env1);
    forged.approvals.push({ ...forged.approvals[0] });
    const v = verifyConstitutionApproval(forged, constitution, author.publicKey, trusted);
    expect(v.accepted).toBe(false);
    expect(v.verified_count).toBeLessThanOrEqual(1);
  });

  it("a duplicated trusted key in the verifier's list does not count twice", () => {
    const { author, a, constitution } = setup();
    const env1 = addConstitutionApproval(
      createConstitutionApproval(constitution, author.publicKey, { requester: "r", required_approvals: 2 }),
      constitution, author.publicKey, a.privateKey, [a.publicKey],
    );
    const v = verifyConstitutionApproval(env1, constitution, author.publicKey, [a.publicKey, a.publicKey]);
    expect(v.accepted).toBe(false);
    expect(v.verified_count).toBe(1);
  });

  it("refuses to sign with a key outside the trusted approver set", () => {
    const { author, outsider, constitution, trusted } = setup();
    const env = createConstitutionApproval(constitution, author.publicKey, { requester: "r" });
    expect(() =>
      addConstitutionApproval(env, constitution, author.publicKey, outsider.privateKey, trusted),
    ).toThrow(/trusted|eligible/i);
  });

  it("approvals from untrusted keys are not counted", () => {
    const { author, a, outsider, constitution, trusted } = setup();
    const env = addConstitutionApproval(
      createConstitutionApproval(constitution, author.publicKey, { requester: "r" }),
      constitution, author.publicKey, outsider.privateKey, [outsider.publicKey],
    );
    const v = verifyConstitutionApproval(env, constitution, author.publicKey, trusted);
    expect(v.accepted).toBe(false);
    expect(v.verified_count).toBe(0);
    void a;
  });

  it("an entry claiming a trusted key id but signed by another key is invalid", () => {
    const { author, a, outsider, constitution, trusted } = setup();
    const env = addConstitutionApproval(
      createConstitutionApproval(constitution, author.publicKey, { requester: "r" }),
      constitution, author.publicKey, outsider.privateKey, [outsider.publicKey],
    );
    const forged = clone(env);
    forged.approvals[0].approver_key_id = a.keyId;
    const v = verifyConstitutionApproval(forged, constitution, author.publicKey, trusted);
    expect(v.accepted).toBe(false);
    expect(v.state).toBe("invalid");
  });

  it("requires at least one trusted approver key to accept", () => {
    const { author, a, constitution, trusted } = setup();
    const env = addConstitutionApproval(
      createConstitutionApproval(constitution, author.publicKey, { requester: "r" }),
      constitution, author.publicKey, a.privateKey, trusted,
    );
    expect(verifyConstitutionApproval(env, constitution, author.publicKey, []).accepted).toBe(false);
  });
});

describe("constitution approval envelope — threshold and time validity", () => {
  it.each([0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, "2" as unknown as number])(
    "rejects invalid required_approvals %s",
    (n) => {
      const { author, constitution } = setup();
      expect(() =>
        createConstitutionApproval(constitution, author.publicKey, { requester: "r", required_approvals: n }),
      ).toThrow(/required_approvals/);
    },
  );

  it.each([0, -1, Number.NaN, Number.POSITIVE_INFINITY])("rejects invalid expires_in_hours %s", (h) => {
    const { author, constitution } = setup();
    expect(() =>
      createConstitutionApproval(constitution, author.publicKey, { requester: "r", expires_in_hours: h }),
    ).toThrow(/expires_in_hours/);
  });

  it("rejects an empty requester", () => {
    const { author, constitution } = setup();
    expect(() =>
      createConstitutionApproval(constitution, author.publicKey, { requester: "" }),
    ).toThrow(/requester/);
  });

  it("structurally rejects a zero quorum in a stored envelope", () => {
    const { author, constitution, trusted } = setup();
    const env = clone(createConstitutionApproval(constitution, author.publicKey, { requester: "r" }));
    (env.terms as { required_approvals: number }).required_approvals = 0;
    const v = verifyConstitutionApproval(env, constitution, author.publicKey, trusted);
    expect(v.accepted).toBe(false);
    expect(v.state).toBe("invalid");
  });

  it("an expired request is neither accepted nor extendable", () => {
    const { author, a, constitution, trusted } = setup();
    const past = new Date(Date.now() - 3 * 3600_000);
    const env = addConstitutionApproval(
      createConstitutionApproval(constitution, author.publicKey, {
        requester: "r", expires_in_hours: 1, now: past,
      }),
      constitution, author.publicKey, a.privateKey, trusted, { now: past },
    );
    expect(verifyConstitutionApproval(env, constitution, author.publicKey, trusted, { now: past }).accepted).toBe(true);
    const v = verifyConstitutionApproval(env, constitution, author.publicKey, trusted);
    expect(v.accepted).toBe(false);
    expect(v.state).toBe("expired");
    expect(() =>
      addConstitutionApproval(env, constitution, author.publicKey, a.privateKey, trusted),
    ).toThrow(/expired/i);
  });

  it("rejects a request dated in the future", () => {
    const { author, a, constitution, trusted } = setup();
    const future = new Date(Date.now() + 24 * 3600_000);
    const env = addConstitutionApproval(
      createConstitutionApproval(constitution, author.publicKey, { requester: "r", now: future }),
      constitution, author.publicKey, a.privateKey, trusted, { now: future },
    );
    const v = verifyConstitutionApproval(env, constitution, author.publicKey, trusted);
    expect(v.accepted).toBe(false);
    expect(v.state).toBe("invalid");
  });

  it("rejects malformed timestamps", () => {
    const { author, constitution, trusted } = setup();
    const env = clone(createConstitutionApproval(constitution, author.publicKey, { requester: "r" }));
    env.terms.expires_at = "not-a-date";
    expect(verifyConstitutionApproval(env, constitution, author.publicKey, trusted).state).toBe("invalid");
  });
});

describe("constitution approval envelope — legacy sidecars are diagnostics only", () => {
  it("never accepts a legacy ApprovalRequest, even with valid legacy signatures", () => {
    const { author, a, constitution, trusted } = setup();
    const legacy = createApprovalRequest(constitution.policy_hash!, "r");
    signApproval(legacy, a.privateKey);
    expect(legacy.status).toBe("approved");

    const v = verifyConstitutionApproval(legacy, constitution, author.publicKey, trusted);
    expect(v.accepted).toBe(false);
    expect(v.state).toBe("legacy");
    expect(() =>
      addConstitutionApproval(legacy, constitution, author.publicKey, a.privateKey, trusted),
    ).toThrow(/legacy/i);
  });

  it("inspectApprovalSidecar reports unauthenticated diagnostics", () => {
    const { author, constitution } = setup();
    const legacy = createApprovalRequest(constitution.policy_hash!, "r", { required_approvals: 2 });
    const d = inspectApprovalSidecar(legacy);
    expect(d.format).toBe("legacy");
    expect(d.authenticated).toBe(false);
    expect(d.claimed_required_approvals).toBe(2);

    const env: ConstitutionApprovalEnvelope = createConstitutionApproval(
      constitution, author.publicKey, { requester: "r" },
    );
    const d2 = inspectApprovalSidecar(env);
    expect(d2.format).toBe("v2");
    expect(d2.authenticated).toBe(false);

    expect(inspectApprovalSidecar("garbage").format).toBe("unknown");
  });

  it("rejects unknown envelope versions and unknown authenticated fields", () => {
    const { author, constitution, trusted } = setup();
    const env = clone(createConstitutionApproval(constitution, author.publicKey, { requester: "r" }));
    const v3 = { ...env, version: 3 };
    expect(verifyConstitutionApproval(v3, constitution, author.publicKey, trusted).state).toBe("invalid");
    const extra = clone(env) as unknown as { terms: Record<string, unknown> };
    extra.terms.eligible_override = true;
    expect(verifyConstitutionApproval(extra, constitution, author.publicKey, trusted).state).toBe("invalid");
  });
});
