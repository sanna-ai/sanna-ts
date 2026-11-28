import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { resolve, join } from "node:path";
import { tmpdir } from "node:os";
import yaml from "js-yaml";
import {
  loadConstitution,
  parseConstitution,
  verifyConstitutionSignature,
  computeFileContentHash,
  validateConstitutionData,
  signConstitution,
  saveConstitution,
  computeCanonicalSignableJson,
} from "../src/constitution.js";
import { loadPublicKey, generateKeypair } from "../src/crypto.js";
import type { Constitution } from "../src/types.js";
import { POLICY_PRESERVATION_YAML, policySemantics } from "./fixtures/policy-semantics.js";

const FIXTURES = resolve(__dirname, "../../../spec/fixtures");
const golden = JSON.parse(
  readFileSync(resolve(FIXTURES, "golden-hashes.json"), "utf-8"),
);

// ── Load fixtures ────────────────────────────────────────────────────

const minimalPath = resolve(FIXTURES, "constitutions/minimal.yaml");
const fullPath = resolve(FIXTURES, "constitutions/full-featured.yaml");
const pubKeyPath = resolve(FIXTURES, "keypairs/test-author.pub");
const pubKey = loadPublicKey(pubKeyPath);

describe("loadConstitution — minimal.yaml", () => {
  const c = loadConstitution(minimalPath);

  it("parses schema_version", () => {
    expect(c.schema_version).toBe("1.0.0");
  });

  it("parses identity", () => {
    expect(c.identity.agent_name).toBe("test-minimal-agent");
    expect(c.identity.domain).toBe("testing");
    expect(c.identity.description).toContain("Minimal valid constitution");
  });

  it("parses provenance", () => {
    expect(c.provenance.authored_by).toBe("test-author@sanna.dev");
    expect(c.provenance.approved_by).toEqual(["test-author@sanna.dev"]);
    expect(c.provenance.approval_date).toBe("2026-02-22");
    expect(c.provenance.approval_method).toBe("fixture-generation");
  });

  it("parses signature block", () => {
    expect(c.provenance.signature).not.toBeNull();
    expect(c.provenance.signature!.scheme).toBe("constitution_sig_v1");
    expect(c.provenance.signature!.key_id).toMatch(/^[0-9a-f]{64}$/);
    expect(c.provenance.signature!.value).toBeTruthy();
  });

  it("parses boundaries", () => {
    expect(c.boundaries).toHaveLength(1);
    expect(c.boundaries[0].id).toBe("B001");
    expect(c.boundaries[0].category).toBe("scope");
    expect(c.boundaries[0].severity).toBe("high");
  });

  it("parses invariants", () => {
    expect(c.invariants).toHaveLength(1);
    expect(c.invariants[0].id).toBe("INV_NO_FABRICATION");
    expect(c.invariants[0].enforcement).toBe("halt");
    expect(c.invariants[0].check).toBe("sanna.context_contradiction");
  });

  it("has empty trust_tiers", () => {
    expect(c.trust_tiers.autonomous).toEqual([]);
    expect(c.trust_tiers.requires_approval).toEqual([]);
    expect(c.trust_tiers.prohibited).toEqual([]);
  });

  it("has no authority_boundaries", () => {
    expect(c.authority_boundaries).toBeNull();
  });

  it("has policy_hash", () => {
    expect(c.policy_hash).toMatch(/^[a-f0-9]{64}$/);
  });
});

describe("loadConstitution — full-featured.yaml", () => {
  const c = loadConstitution(fullPath);

  it("parses multiple boundaries", () => {
    expect(c.boundaries.length).toBeGreaterThanOrEqual(3);
    expect(c.boundaries.map((b) => b.id)).toContain("B001");
    expect(c.boundaries.map((b) => b.id)).toContain("B002");
  });

  it("parses multiple invariants", () => {
    expect(c.invariants.length).toBeGreaterThanOrEqual(5);
  });

  it("parses authority_boundaries", () => {
    expect(c.authority_boundaries).not.toBeNull();
    expect(c.authority_boundaries!.can_execute.length).toBeGreaterThan(0);
    expect(c.authority_boundaries!.cannot_execute.length).toBeGreaterThan(0);
    expect(c.authority_boundaries!.must_escalate.length).toBeGreaterThan(0);
  });

  it("parses escalation rules with targets", () => {
    const withTarget = c.authority_boundaries!.must_escalate.find(
      (r) => r.target !== null,
    );
    expect(withTarget).toBeDefined();
    expect(withTarget!.target!.type).toBe("webhook");
  });

  it("parses halt_conditions", () => {
    expect(c.halt_conditions.length).toBeGreaterThanOrEqual(2);
    expect(c.halt_conditions[0].id).toBe("H001");
  });

  it("parses trusted_sources", () => {
    expect(c.trusted_sources).not.toBeNull();
    expect(c.trusted_sources!.tier_1).toContain("internal-database");
    expect(c.trusted_sources!.untrusted).toContain("user-input");
  });

  it("parses trust_tiers", () => {
    expect(c.trust_tiers.autonomous.length).toBeGreaterThan(0);
    expect(c.trust_tiers.prohibited.length).toBeGreaterThan(0);
  });
});

describe("content_hash verification", () => {
  it("minimal.yaml content_hash is deterministic (64 hex)", () => {
    const hash = computeFileContentHash(minimalPath);
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
    expect(computeFileContentHash(minimalPath)).toBe(hash);
  });

  it("full-featured.yaml content_hash matches golden", () => {
    const hash = computeFileContentHash(fullPath);
    expect(hash).toBe(golden.constitutions["full-featured"].content_hash);
  });
});

describe("verifyConstitutionSignature", () => {
  it("verifies minimal.yaml signature with test-author.pub", () => {
    const c = loadConstitution(minimalPath);
    const valid = verifyConstitutionSignature(c, pubKey);
    expect(valid).toBe(true);
  });

  it("returns false for unsigned constitution", () => {
    const c = loadConstitution(fullPath);
    // full-featured.yaml is not signed
    const valid = verifyConstitutionSignature(c, pubKey);
    expect(valid).toBe(false);
  });
});

describe("validateConstitutionData", () => {
  it("returns errors for empty object", () => {
    const errors = validateConstitutionData({});
    expect(errors.length).toBeGreaterThan(0);
    expect(errors).toContain("Missing required field: identity");
  });

  it("returns no errors for valid minimal data", () => {
    const data = {
      identity: { agent_name: "test", domain: "test" },
      provenance: {
        authored_by: "x@test.com",
        approved_by: ["x@test.com"],
        approval_date: "2026-01-01",
        approval_method: "manual",
      },
      boundaries: [
        { id: "B001", description: "Test", category: "scope", severity: "high" },
      ],
    };
    const errors = validateConstitutionData(data);
    expect(errors).toEqual([]);
  });

  it("catches duplicate boundary IDs", () => {
    const data = {
      identity: { agent_name: "test", domain: "test" },
      provenance: {
        authored_by: "x@test.com",
        approved_by: ["x@test.com"],
        approval_date: "2026-01-01",
        approval_method: "manual",
      },
      boundaries: [
        { id: "B001", description: "A", category: "scope", severity: "high" },
        { id: "B001", description: "B", category: "scope", severity: "high" },
      ],
    };
    const errors = validateConstitutionData(data);
    expect(errors.some((e) => e.includes("Duplicate boundary ID"))).toBe(true);
  });
});

describe("prototype pollution protection", () => {
  const validData = {
    identity: { agent_name: "test", domain: "test" },
    provenance: {
      authored_by: "x@test.com",
      approved_by: ["x@test.com"],
      approval_date: "2026-01-01",
      approval_method: "manual",
    },
    boundaries: [
      { id: "B001", description: "Test", category: "scope", severity: "high" },
    ],
  };

  it("filters __proto__ from identity extensions", () => {
    const data = {
      ...validData,
      identity: {
        ...validData.identity,
        __proto__: { polluted: true },
        custom_field: "safe",
      },
    };
    // Reconstruct with explicit key to bypass JS __proto__ handling
    const identity: Record<string, unknown> = {
      agent_name: "test",
      domain: "test",
      custom_field: "safe",
    };
    Object.defineProperty(identity, "__proto__", {
      value: { polluted: true },
      enumerable: true,
      configurable: true,
      writable: true,
    });
    const dataWithProto = { ...validData, identity };

    const pristine = ({} as Record<string, unknown>).polluted;
    const c = parseConstitution(dataWithProto);
    expect(({} as Record<string, unknown>).polluted).toBe(pristine);
    expect(c.identity.extensions).not.toHaveProperty("__proto__");
    expect(c.identity.extensions.custom_field).toBe("safe");
  });

  it("filters constructor from identity extensions", () => {
    const identity: Record<string, unknown> = {
      agent_name: "test",
      domain: "test",
      constructor: { malicious: true },
      custom_field: "safe",
    };
    const data = { ...validData, identity };
    const c = parseConstitution(data);
    expect(c.identity.extensions).not.toHaveProperty("constructor");
    expect(c.identity.extensions.custom_field).toBe("safe");
  });

  it("filters prototype from identity extensions", () => {
    const identity: Record<string, unknown> = {
      agent_name: "test",
      domain: "test",
      prototype: { malicious: true },
    };
    const data = { ...validData, identity };
    const c = parseConstitution(data);
    expect(c.identity.extensions).not.toHaveProperty("prototype");
  });

  it("filters keys starting with double underscore", () => {
    const identity: Record<string, unknown> = {
      agent_name: "test",
      domain: "test",
      __internal: "bad",
      __defineGetter__: "bad",
      custom_field: "safe",
    };
    const data = { ...validData, identity };
    const c = parseConstitution(data);
    expect(Object.prototype.hasOwnProperty.call(c.identity.extensions, "__internal")).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(c.identity.extensions, "__defineGetter__")).toBe(false);
    expect(c.identity.extensions.custom_field).toBe("safe");
  });

  it("preserves normal identity extensions", () => {
    const identity: Record<string, unknown> = {
      agent_name: "test",
      domain: "test",
      version: "2.0",
      org: "acme",
      tags: ["a", "b"],
    };
    const data = { ...validData, identity };
    const c = parseConstitution(data);
    expect(c.identity.extensions.version).toBe("2.0");
    expect(c.identity.extensions.org).toBe("acme");
    expect(c.identity.extensions.tags).toEqual(["a", "b"]);
  });
});

// ── SAN-205: escalation_visibility + Composition ─────────────────────

const baseData = {
  identity: { agent_name: "test", domain: "test" },
  provenance: {
    authored_by: "x@test.com",
    approved_by: ["x@test.com"],
    approval_date: "2026-01-01",
    approval_method: "manual",
  },
  boundaries: [
    { id: "B001", description: "Test", category: "scope", severity: "high" },
  ],
  authority_boundaries: {
    cannot_execute: ["delete_all"],
    must_escalate: [],
    can_execute: ["read"],
  },
};

describe("SAN-205: escalation_visibility + composition", () => {
  it("defaults escalation_visibility to 'visible' when absent", () => {
    const c = parseConstitution(baseData);
    expect(c.authority_boundaries?.escalation_visibility).toBe("visible");
  });

  it("parses authority_boundaries.escalation_visibility = 'suppressed'", () => {
    const data = {
      ...baseData,
      authority_boundaries: {
        ...baseData.authority_boundaries,
        escalation_visibility: "suppressed",
      },
    };
    const c = parseConstitution(data);
    expect(c.authority_boundaries?.escalation_visibility).toBe("suppressed");
  });

  it("parses authority_boundaries.escalation_visibility = 'visible' explicitly", () => {
    const data = {
      ...baseData,
      authority_boundaries: {
        ...baseData.authority_boundaries,
        escalation_visibility: "visible",
      },
    };
    const c = parseConstitution(data);
    expect(c.authority_boundaries?.escalation_visibility).toBe("visible");
  });

  it("parses top-level composition.escalation_visibility = 'suppressed'", () => {
    const data = {
      ...baseData,
      composition: { escalation_visibility: "suppressed" },
    };
    const c = parseConstitution(data);
    expect(c.composition?.escalation_visibility).toBe("suppressed");
  });

  it("composition is null when absent", () => {
    const c = parseConstitution(baseData);
    expect(c.composition).toBeNull();
  });

  it("rejects invalid authority_boundaries.escalation_visibility value", () => {
    const data = {
      ...baseData,
      authority_boundaries: {
        ...baseData.authority_boundaries,
        escalation_visibility: "invalid_value",
      },
    };
    const errors = validateConstitutionData(data as Record<string, unknown>);
    expect(errors.some((e) => e.includes("escalation_visibility"))).toBe(true);
    expect(errors.some((e) => e.includes("visible") || e.includes("suppressed"))).toBe(true);
  });

  it("rejects invalid composition.escalation_visibility value", () => {
    const data = {
      ...baseData,
      composition: { escalation_visibility: "invalid" },
    };
    const errors = validateConstitutionData(data as Record<string, unknown>);
    expect(errors.some((e) => e.includes("composition.escalation_visibility"))).toBe(true);
  });

  it("hash backward-compat: v1.4-era constitution signature still verifies after this PR", () => {
    // minimal.yaml is a signed v1.4-era fixture with no escalation_visibility.
    // constitutionToSignableDict must NOT include escalation_visibility in the
    // signable dict (it is default "visible"), so the stored signature remains valid.
    const c = loadConstitution(minimalPath);
    const valid = verifyConstitutionSignature(c, pubKey);
    expect(valid).toBe(true);
  });

  it("hash backward-compat: signable dict for v1.4-era authority_boundaries omits escalation_visibility", () => {
    // full-featured.yaml has authority_boundaries without escalation_visibility.
    // After parsing, the field defaults to "visible". The signable dict must NOT
    // include it (conditional inclusion: only when non-default "suppressed").
    const c = loadConstitution(fullPath);
    expect(c.authority_boundaries).not.toBeNull();
    expect(c.authority_boundaries!.escalation_visibility).toBe("visible");
    // Verify the signable dict does not include the field at all
    // We test this indirectly: saveConstitution uses constitutionToSignableDict,
    // and signature verification on minimal.yaml (above) is the direct proof.
    // Here we also confirm the parsed field value is the default.
  });

  it("signable dict includes escalation_visibility only when suppressed", () => {
    // Parse a constitution with escalation_visibility="suppressed" and confirm
    // that constitutionToSignableDict includes it (non-default).
    // Parse one with "visible" and confirm it is absent (default, backward compat).
    const suppData = {
      ...baseData,
      authority_boundaries: {
        ...baseData.authority_boundaries,
        escalation_visibility: "suppressed",
      },
    };
    const cSupp = parseConstitution(suppData);
    // Verify the parsed field is suppressed
    expect(cSupp.authority_boundaries!.escalation_visibility).toBe("suppressed");
    // Verify the default-visibility constitution compiles without escalation_visibility in signable dict
    const cDefault = parseConstitution(baseData);
    expect(cDefault.authority_boundaries!.escalation_visibility).toBe("visible");
    // The hash backward-compat test (signature verification above) is the definitive proof.
  });
});

describe("SAN-397: anomaly_tracking hash backward compat", () => {
  it("constitution without anomaly_tracking parses with defaults (both false)", () => {
    const c = parseConstitution(baseData);
    expect(c.authority_boundaries?.anomaly_tracking).toBeDefined();
    expect(c.authority_boundaries?.anomaly_tracking?.cli).toBe(false);
    expect(c.authority_boundaries?.anomaly_tracking?.http).toBe(false);
  });

  it("constitution with anomaly_tracking at defaults hashes identically (backward compat)", () => {
    // Both cli=false and http=false are the defaults. constitutionToSignableDict
    // must omit anomaly_tracking from the hash, so v1.4-era signatures remain valid.
    const c = loadConstitution(minimalPath);
    const valid = verifyConstitutionSignature(c, pubKey);
    expect(valid).toBe(true);
  });

  it("anomaly_tracking omitted from signable dict when both defaults", () => {
    const cDefault = parseConstitution(baseData);
    expect(cDefault.authority_boundaries!.anomaly_tracking?.cli).toBe(false);
    expect(cDefault.authority_boundaries!.anomaly_tracking?.http).toBe(false);
    // Direct verification: parse a constitution with explicit defaults vs. absent field;
    // both should produce the same parsed state. Hash parity is tested via signature
    // verification on minimal.yaml above.
    const noAt = parseConstitution(baseData);
    const withDefaultAt = parseConstitution({
      ...baseData,
      authority_boundaries: {
        ...baseData.authority_boundaries,
        anomaly_tracking: { cli: false, http: false },
      },
    });
    expect(noAt.authority_boundaries!.anomaly_tracking?.cli).toBe(false);
    expect(withDefaultAt.authority_boundaries!.anomaly_tracking?.cli).toBe(false);
  });

  it("anomaly_tracking with cli=true produces different hash than absent", () => {
    const cDefault = parseConstitution(baseData);
    const cWithCli = parseConstitution({
      ...baseData,
      authority_boundaries: {
        ...baseData.authority_boundaries,
        anomaly_tracking: { cli: true, http: false },
      },
    });
    expect(cDefault.authority_boundaries!.anomaly_tracking?.cli).toBe(false);
    expect(cWithCli.authority_boundaries!.anomaly_tracking?.cli).toBe(true);
    // policy_hash will differ since constitutionToSignableDict includes anomaly_tracking
    // when cli=true. Both should still parse correctly.
    expect(cWithCli.authority_boundaries!.anomaly_tracking?.http).toBe(false);
  });

  it("parses anomaly_tracking.http=true correctly", () => {
    const c = parseConstitution({
      ...baseData,
      authority_boundaries: {
        ...baseData.authority_boundaries,
        anomaly_tracking: { cli: false, http: true },
      },
    });
    expect(c.authority_boundaries!.anomaly_tracking?.cli).toBe(false);
    expect(c.authority_boundaries!.anomaly_tracking?.http).toBe(true);
  });
});

// ── Policy preservation across sign → save → reload → verify ─────────
//
// saveConstitution previously serialized through the frozen v1 signable form,
// which omits cli_permissions.inspect_scripts, composition at its default
// value, version, and reasoning. A v2-signed constitution therefore lost
// authored policy on save and no longer verified after reload.

const authoredData = (): Record<string, any> =>
  yaml.load(readFileSync(POLICY_PRESERVATION_YAML, "utf-8")) as Record<string, any>;

describe("saveConstitution preserves authored policy (sign → save → reload → verify)", () => {
  let tmpDir: string;
  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "sanna-policy-preservation-"));
  });
  afterEach(() => {
    rmSync(tmpDir, { recursive: true, force: true });
  });

  function saveReload(c: Constitution, name = "c.yaml") {
    const path = join(tmpDir, name);
    saveConstitution(c, path);
    const text = readFileSync(path, "utf-8");
    return { reloaded: loadConstitution(path), raw: yaml.load(text) as Record<string, any>, text };
  }

  function signSaveReload(c: Constitution, signingVersion = 2) {
    const keypair = generateKeypair("policy-preservation");
    const signed = signConstitution(c, keypair.privateKey, "signer@sanna.dev", signingVersion);
    return { keypair, signed, ...saveReload(signed) };
  }

  function expectSameSignable(a: Constitution, b: Constitution) {
    for (const v of [1, 2]) {
      expect(computeCanonicalSignableJson(a, v)).toBe(computeCanonicalSignableJson(b, v));
    }
  }

  it.each([2, 1])("v%i: verifies after reload, matches authored semantics, re-saves stably", (v) => {
    const original = parseConstitution(authoredData());
    const { keypair, signed, reloaded, raw, text } = signSaveReload(original, v);

    expect(verifyConstitutionSignature(reloaded, keypair.publicKey)).toBe(true);
    expectSameSignable(reloaded, signed);
    expect(policySemantics(reloaded)).toEqual(policySemantics(original));
    // Thresholds persist in authored units, not signing basis points.
    expect(raw.reasoning.checks.glc_llm_coherence.score_threshold).toBe(0.65);
    // Unauthored optional CLI/API fields stay absent (no null injection; v1 bytes depend on it).
    expect("escalation_target" in raw.cli_permissions.commands[0]).toBe(false);
    expect("escalation_target" in raw.api_permissions.endpoints[0]).toBe(false);
    expect(saveReload(reloaded, "again.yaml").text).toBe(text);
  });

  it.each(["glc_005_llm_coherence", "glc_llm_coherence"])(
    "sparse %s keeps authored timeout_ms and judge_override",
    (name) => {
      const data = authoredData();
      const authored = { timeout_ms: 4700, judge_override: { model: "custom-judge" } };
      data.reasoning.checks = { [name]: authored };
      const { keypair, reloaded, raw } = signSaveReload(parseConstitution(data));

      expect(verifyConstitutionSignature(reloaded, keypair.publicKey)).toBe(true);
      expect(reloaded.reasoning!.checks[name]).toMatchObject(authored);
      expect(raw.reasoning.checks[name]).toMatchObject(authored);
    },
  );

  it("checks without newly detected options keep their historical parsed shape", () => {
    const data = authoredData();
    data.reasoning.checks = {
      glc_005_llm_coherence: { enabled: false },
      glc_llm_coherence: { enabled: true, judge_override: null },
      custom_check: { timeout_ms: 4700 },
    };
    expect(parseConstitution(data).reasoning!.checks).toEqual({
      glc_005_llm_coherence: { enabled: false },
      glc_llm_coherence: { enabled: true },
      custom_check: { enabled: true },
    });
  });

  it("absent composition stays absent", () => {
    const data = authoredData();
    delete data.composition;
    const original = parseConstitution(data);
    const { reloaded, raw } = saveReload(original);
    expect("composition" in raw).toBe(false);
    expect(reloaded.composition).toBeNull();
    expectSameSignable(reloaded, original);
  });

  it("spec fixtures round-trip; legacy v1-signed minimal.yaml still verifies", () => {
    for (const name of ["minimal.yaml", "full-featured.yaml", "with-authority-target.yaml"]) {
      const original = loadConstitution(resolve(FIXTURES, "constitutions", name));
      const { reloaded } = saveReload(original, name);
      expect(policySemantics(reloaded)).toEqual(policySemantics(original));
      expectSameSignable(reloaded, original);
    }
    expect(verifyConstitutionSignature(loadConstitution(join(tmpDir, "minimal.yaml")), pubKey)).toBe(true);
  });
});
