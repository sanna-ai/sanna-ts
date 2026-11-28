/**
 * Receipt canonicalization: spec §3.1 UTF-8 key order for new receipts,
 * verify-only support for historical TypeScript receipts (UTF-16 code-unit
 * key order from the JCS `canonicalize` package).
 *
 * The two orders differ only when one property name reaches a
 * supplementary-plane character (surrogate pair) where another has a BMP
 * character in U+E000..U+FFFF. S / P below are such a pair:
 *   §3.1 / Python sort_keys:  P (U+E123, EF 84 A3) < S (U+10400, F0 90 90 80)
 *   legacy TS (UTF-16):       S (0xD801 ...)      < P (0xE123)
 *
 * Historical TS receipts are reproduced with the unchanged public JCS
 * primitives (`hashObj`, `canonicalize`) that earlier releases used for
 * content hashes, every hash_obj fingerprint component and the
 * receipt_sig_v1 signing bytes.
 */

import { describe, it, expect, beforeAll, afterEach } from "vitest";
import { createHash } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync, readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";

import {
  canonicalize,
  canonicalizeReceipt,
  hashObj,
  hashReceiptObj,
  receiptKeyOrderDiverges,
  LEGACY_RECEIPT_CANONICAL_PROFILE,
  RECEIPT_CANONICAL_PROFILE,
} from "../src/hashing.js";
import { generateKeypair, getKeyId, sign, verify, sanitizeForSigning, loadPublicKey } from "../src/crypto.js";
import { generateReceipt, signReceipt, computeFingerprints } from "../src/receipt.js";
import { verifyReceipt } from "../src/verifier.js";
import { checkR5TamperEvident } from "../src/aarm.js";
import { createBundle, verifyBundle } from "../src/bundle.js";
import { signConstitution, saveConstitution, exportPublicKeyPem } from "../src/index.js";
import type { Constitution } from "../src/types.js";

type R = Record<string, unknown>;

const S = "\u{10400}"; // supplementary plane (surrogate pair D801 DC00)
const P = ""; // BMP private use
const sha256 = (s: string): string => createHash("sha256").update(s, "utf-8").digest("hex");
const LEGACY_WARNING = "LEGACY_UTF16_KEY_ORDER";

// Nested divergent property names in inputs, integer-looking names in outputs,
// and a fingerprint-bound extension with divergent names.
function inputsForward(): R {
  return { [S]: "supp", [P]: "pua", nested: { [S]: 1, [P]: [{ [S]: true, [P]: null }] } };
}
function inputsReversed(): R {
  return { nested: { [P]: [{ [P]: null, [S]: true }], [S]: 1 }, [P]: "pua", [S]: "supp" };
}
function outputsForward(): R {
  return { b: { "2": 2, "10": 10 }, "9": "nine", "10": "ten", [S]: "s", [P]: "p" };
}
function outputsReversed(): R {
  return { [P]: "p", [S]: "s", "10": "ten", "9": "nine", b: { "10": 10, "2": 2 } };
}
function extensionForward(): R {
  return { "com.example.meta": { [S]: "s", [P]: { [S]: 0, [P]: 1 } } };
}
function extensionReversed(): R {
  return { "com.example.meta": { [P]: { [P]: 1, [S]: 0 }, [S]: "s" } };
}

// CPython: json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
const PY_INPUTS = `{"nested":{"${P}":[{"${P}":null,"${S}":true}],"${S}":1},"${P}":"pua","${S}":"supp"}`;
const PY_OUTPUTS = `{"10":"ten","9":"nine","b":{"10":10,"2":2},"${P}":"p","${S}":"s"}`;
// Earlier TypeScript releases (JCS, UTF-16 code-unit order)
const LEGACY_INPUTS = `{"nested":{"${S}":1,"${P}":[{"${S}":true,"${P}":null}]},"${S}":"supp","${P}":"pua"}`;

type Extra = Partial<Parameters<typeof generateReceipt>[0]>;

function newReceipt(reversed = false, extra: Extra = {}): R {
  return generateReceipt({
    correlation_id: "unicode-key-order",
    inputs: reversed ? inputsReversed() : inputsForward(),
    outputs: reversed ? outputsReversed() : outputsForward(),
    checks: [{ check_id: "C1", passed: true, severity: "info", evidence: null }],
    extensions: reversed ? extensionReversed() : extensionForward(),
    agent_identity: { agent_session_id: "sess-unicode" },
    ...extra,
  }) as unknown as R;
}

/** receipt_sig_v1 exactly as earlier TS releases computed it (JCS bytes). */
function legacyTsSign(receipt: R, key: KeyObject): R {
  const sigBlock: R = {
    signature: "",
    key_id: getKeyId(key),
    signed_by: "historic-ts",
    signed_at: "2026-01-15T00:00:00.000Z",
    scheme: "receipt_sig_v1",
  };
  receipt.receipt_signature = sigBlock;
  sigBlock.signature = sign(Buffer.from(canonicalize(sanitizeForSigning(receipt)), "utf-8"), key);
  return receipt;
}

/** receipt_sig_v1 forced over §3.1 bytes regardless of the receipt's evidence (builds mixtures). */
function forcedUtf8Sign(receipt: R, key: KeyObject): R {
  const sigBlock: R = {
    signature: "",
    key_id: getKeyId(key),
    signed_by: "mixed",
    signed_at: "2026-01-15T00:00:00.000Z",
    scheme: "receipt_sig_v1",
  };
  receipt.receipt_signature = sigBlock;
  sigBlock.signature = sign(Buffer.from(canonicalizeReceipt(sanitizeForSigning(receipt)), "utf-8"), key);
  return receipt;
}

/** Which byte order a receipt's receipt_sig_v1 signature actually covers. */
function signedOrder(receipt: R, key: KeyObject): { utf8: boolean; legacy: boolean } {
  const signable = structuredClone(receipt);
  const signature = String((signable.receipt_signature as R).signature);
  (signable.receipt_signature as R).signature = "";
  const sanitized = sanitizeForSigning(signable);
  return {
    utf8: verify(Buffer.from(canonicalizeReceipt(sanitized), "utf-8"), signature, key),
    legacy: verify(Buffer.from(canonicalize(sanitized), "utf-8"), signature, key),
  };
}

/** A receipt as an earlier TS release wrote it: every hash/fingerprint/signature in JCS order. */
function historicTsReceipt(key: KeyObject | null, reversed = false, extra: Extra = {}): R {
  const r = newReceipt(reversed, extra);
  r.context_hash = hashObj(r.inputs);
  r.output_hash = hashObj(r.outputs);
  const fp = computeFingerprints(r, LEGACY_RECEIPT_CANONICAL_PROFILE);
  r.receipt_fingerprint = fp.receipt_fingerprint;
  r.full_fingerprint = fp.full_fingerprint;
  if (key) legacyTsSign(r, key);
  return JSON.parse(JSON.stringify(r)) as R; // as stored on disk
}

const stored = (r: R): R => JSON.parse(JSON.stringify(r)) as R;

let kpA: ReturnType<typeof generateKeypair>;
let kpB: ReturnType<typeof generateKeypair>;
beforeAll(() => {
  kpA = generateKeypair("a");
  kpB = generateKeypair("b");
});

// ── Primitive ────────────────────────────────────────────────────────

describe("canonicalizeReceipt (spec §3.1)", () => {
  it("test names are the intended code points", () => {
    expect([...P].map((c) => c.codePointAt(0))).toEqual([0xe123]); // literal U+E123 in source
    expect([...S].map((c) => c.codePointAt(0))).toEqual([0x10400]);
  });

  it("orders property names by UTF-8 bytes recursively (Python sort_keys), insertion-order independent", () => {
    expect(canonicalizeReceipt(inputsForward())).toBe(PY_INPUTS);
    expect(canonicalizeReceipt(inputsReversed())).toBe(PY_INPUTS);
    expect(canonicalizeReceipt(outputsForward())).toBe(PY_OUTPUTS);
    expect(canonicalizeReceipt(outputsReversed())).toBe(PY_OUTPUTS);
  });

  it("legacy profile reproduces the historical JCS bytes; plain canonicalize is unchanged", () => {
    expect(canonicalizeReceipt(inputsForward(), LEGACY_RECEIPT_CANONICAL_PROFILE)).toBe(LEGACY_INPUTS);
    expect(canonicalize(inputsReversed())).toBe(LEGACY_INPUTS);
    expect(hashObj(inputsForward())).toBe(sha256(LEGACY_INPUTS));
    expect(hashReceiptObj(inputsForward())).toBe(sha256(PY_INPUTS));
  });

  it("integer-looking names sort lexically, not numerically", () => {
    expect(canonicalizeReceipt({ "9": 0, "10": 1, a: { "2": 0, "10": 1 } })).toBe(
      '{"10":1,"9":0,"a":{"10":1,"2":0}}',
    );
  });

  it("matches canonicalize for arrays, scalars and non-divergent names", () => {
    const v = { z: [3, 1, { y: null, x: "é<>&\n\u0001" }], a: true, m: -0, "é": 7, k: [] };
    expect(canonicalizeReceipt(v)).toBe(canonicalize(v));
    expect(receiptKeyOrderDiverges(v)).toBe(false);
    expect(() => canonicalizeReceipt({ f: 1.5 })).toThrow(TypeError);
  });

  it("rejects property names that are not valid Unicode; legacy profile still reads them", () => {
    expect(() => canonicalizeReceipt({ "\uD800": 1 })).toThrow(/not valid Unicode/);
    expect(canonicalizeReceipt({ "\uD800": 1 }, LEGACY_RECEIPT_CANONICAL_PROFILE)).toBe('{"\\ud800":1}');
    expect(receiptKeyOrderDiverges({ a: [{ "\uDC00": 1 }] })).toBe(true);
  });

  it("detects divergence only where the two orders differ", () => {
    expect(receiptKeyOrderDiverges({ a: [{ b: { [S]: 1, [P]: 2 } }] })).toBe(true);
    expect(receiptKeyOrderDiverges({ [S]: 1, b: 2 })).toBe(false);
    expect(receiptKeyOrderDiverges({ [P]: 1, "é": 2 })).toBe(false);
  });
});

// ── New receipts ─────────────────────────────────────────────────────

describe("new receipts use §3.1 for every hash, fingerprint and signature", () => {
  it("content hashes are the Python digests; reverse insertion order is identical", () => {
    const fwd = newReceipt(false);
    const rev = newReceipt(true);
    expect(fwd.context_hash).toBe(sha256(PY_INPUTS));
    expect(fwd.output_hash).toBe(sha256(PY_OUTPUTS));
    expect(rev.context_hash).toBe(fwd.context_hash);
    expect(rev.output_hash).toBe(fwd.output_hash);
    expect(rev.receipt_fingerprint).toBe(fwd.receipt_fingerprint);
    expect(rev.full_fingerprint).toBe(fwd.full_fingerprint);
    expect(computeFingerprints(fwd, LEGACY_RECEIPT_CANONICAL_PROFILE).full_fingerprint).not.toBe(
      fwd.full_fingerprint,
    );
  });

  it("signature covers the §3.1 bytes and verifies without the legacy path", () => {
    const r = signReceipt(newReceipt(true), kpA.privateKey, "new-ts");
    const signable = structuredClone(r);
    const signature = String((signable.receipt_signature as R).signature);
    (signable.receipt_signature as R).signature = "";
    const utf8Bytes = Buffer.from(canonicalizeReceipt(sanitizeForSigning(signable)), "utf-8");
    const legacyBytes = Buffer.from(canonicalize(sanitizeForSigning(signable)), "utf-8");
    expect(verify(utf8Bytes, signature, kpA.publicKey)).toBe(true);
    expect(verify(legacyBytes, signature, kpA.publicKey)).toBe(false);

    const result = verifyReceipt(stored(r), kpA.publicKey);
    expect(result.errors).toEqual([]);
    expect(result.valid).toBe(true);
    expect(result.canonical_profile).toBe(RECEIPT_CANONICAL_PROFILE);
    expect(result.warnings.some((w) => w.startsWith(LEGACY_WARNING))).toBe(false);
  });

  it("rejects new writes with property names that are not valid Unicode", () => {
    expect(() =>
      generateReceipt({ correlation_id: "x", inputs: { "\uD800": 1 }, outputs: {}, checks: [] }),
    ).toThrow(/not valid Unicode/);
  });

  it("wrong key is rejected (no profile fallback rescues it)", () => {
    const r = signReceipt(newReceipt(), kpA.privateKey, "new-ts");
    const result = verifyReceipt(stored(r), kpB.publicKey);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes("key_id mismatch"))).toBe(true);
  });
});

// ── Historical receipts ──────────────────────────────────────────────

describe("historical TypeScript receipts (UTF-16 key order) still verify", () => {
  it("signed historic receipt verifies entirely under the legacy profile", () => {
    for (const reversed of [false, true]) {
      const r = historicTsReceipt(kpA.privateKey, reversed);
      const result = verifyReceipt(r, kpA.publicKey);
      expect(result.errors).toEqual([]);
      expect(result.valid).toBe(true);
      expect(result.canonical_profile).toBe(LEGACY_RECEIPT_CANONICAL_PROFILE);
      expect(result.checks_performed).toContain("signature");
      expect(result.warnings.some((w) => w.startsWith(LEGACY_WARNING))).toBe(true);
    }
  });

  it("same content under each profile verifies with its own key; wrong key fails", () => {
    const historicA = historicTsReceipt(kpA.privateKey);
    const historicB = historicTsReceipt(kpB.privateKey);
    const fresh = stored(signReceipt(newReceipt(), kpA.privateKey, "new-ts"));
    expect(historicA.context_hash).toBe(historicB.context_hash);
    expect(historicA.context_hash).not.toBe(fresh.context_hash);
    expect(verifyReceipt(historicA, kpA.publicKey).valid).toBe(true);
    expect(verifyReceipt(historicB, kpB.publicKey).valid).toBe(true);
    expect(verifyReceipt(fresh, kpA.publicKey).valid).toBe(true);
    const wrong = verifyReceipt(historicA, kpB.publicKey);
    expect(wrong.valid).toBe(false);
    expect(wrong.errors.some((e) => e.includes("key_id mismatch"))).toBe(true);
  });

  it("unsigned historic receipt is integrity-checked only, never authenticated", () => {
    const r = historicTsReceipt(null);
    const result = verifyReceipt(r);
    expect(result.valid).toBe(true);
    expect(result.canonical_profile).toBe(LEGACY_RECEIPT_CANONICAL_PROFILE);
    expect(result.checks_performed).not.toContain("signature");
    // A key cannot authenticate a receipt that carries no signature.
    const keyed = verifyReceipt(r, kpA.publicKey);
    expect(keyed.valid).toBe(false);
    expect(keyed.errors).toContain("Receipt has no signature");
  });

  it("tampered historic content fails", () => {
    const r = historicTsReceipt(kpA.privateKey);
    ((r.inputs as R).nested as R)[S] = 2;
    const result = verifyReceipt(r, kpA.publicKey);
    expect(result.valid).toBe(false);
  });

  it("signature-only ordering difference (divergence outside fingerprinted fields)", () => {
    // identity_verification is signed but not fingerprinted; all other names are ASCII.
    const base = generateReceipt({
      correlation_id: "sig-only",
      inputs: { q: "x" },
      outputs: { r: "y" },
      checks: [],
      agent_identity: { agent_session_id: "sess" },
    }) as unknown as R;
    base.identity_verification = {
      total_claims: 1, verified: 1, failed: 0, unverified: 0, all_verified: true,
      claims: [{ provider: "p", claim_type: "t", credential_id: "c", status: "verified", meta: { [S]: 1, [P]: 2 } }],
    };
    const historic = stored(legacyTsSign(structuredClone(base), kpA.privateKey));
    expect(computeFingerprints(historic).full_fingerprint).toBe(historic.full_fingerprint);
    const h = verifyReceipt(historic, kpA.publicKey);
    expect(h.errors).toEqual([]);
    expect(h.canonical_profile).toBe(LEGACY_RECEIPT_CANONICAL_PROFILE);

    const fresh = stored(signReceipt(structuredClone(base), kpA.privateKey, "new-ts"));
    const f = verifyReceipt(fresh, kpA.publicKey);
    expect(f.errors).toEqual([]);
    expect(f.canonical_profile).toBe(RECEIPT_CANONICAL_PROFILE);
  });
});

// ── Re-signing with the public signer ────────────────────────────────

describe("signReceipt re-signing a stored receipt with a fresh key", () => {
  // Gateway call content with Unicode argument names (divergent in inputs,
  // outputs and the fingerprinted extensions).
  const gatewayParams: Extra = {
    inputs: { tool: "files_search", args: { [S]: "supp", [P]: { [S]: 1, [P]: [2] } } },
    outputs: { content: [{ type: "text", text: "ok", meta: { [P]: "p", [S]: "s" } }] },
    enforcementSurface: "gateway",
    content_mode: "full",
  };
  const COMMITMENTS = ["receipt_id", "context_hash", "output_hash", "receipt_fingerprint", "full_fingerprint"];
  const withoutSignature = (r: R): string => {
    const c = structuredClone(r);
    delete c.receipt_signature;
    return JSON.stringify(c);
  };

  it("historic full-content gateway receipt keeps its evidence and stays verifiable", () => {
    // Exactly as an earlier TS release archived it (legacy order everywhere, signed by an old key).
    const old = generateKeypair("old");
    const archived = JSON.stringify(historicTsReceipt(old.privateKey, false, gatewayParams), null, 2);
    const original = JSON.parse(archived) as R;
    expect(verifyReceipt(original, old.publicKey).canonical_profile).toBe(LEGACY_RECEIPT_CANONICAL_PROFILE);

    const fresh = generateKeypair("fresh");
    const resigned = signReceipt(JSON.parse(archived) as R, fresh.privateKey, "re-signer");

    // The archived source is untouched and still verifies under its original key.
    const archivedCheck = verifyReceipt(JSON.parse(archived) as R, old.publicKey);
    expect(archivedCheck.errors).toEqual([]);
    expect(archivedCheck.canonical_profile).toBe(LEGACY_RECEIPT_CANONICAL_PROFILE);
    for (const k of COMMITMENTS) expect(resigned[k], k).toBe(original[k]);
    expect(withoutSignature(resigned)).toBe(withoutSignature(original));
    expect((resigned.receipt_signature as R).key_id).toBe(fresh.keyId);
    expect(signedOrder(resigned, fresh.publicKey)).toEqual({ utf8: false, legacy: true });

    const result = verifyReceipt(stored(resigned), fresh.publicKey);
    expect(result.errors).toEqual([]);
    expect(result.valid).toBe(true);
    expect(result.canonical_profile).toBe(LEGACY_RECEIPT_CANONICAL_PROFILE);
    expect(checkR5TamperEvident([stored(resigned)], fresh.publicKey).status).toBe("PASS");
  });

  it("historic stripped hashes_only gateway receipt: fingerprints decide, digests are kept", () => {
    const old = generateKeypair("old");
    const r = historicTsReceipt(null, false, { ...gatewayParams, content_mode: "hashes_only" });
    r.inputs = {};
    r.outputs = {};
    const archived = JSON.stringify(stored(legacyTsSign(r, old.privateKey)));
    const original = JSON.parse(archived) as R;

    const fresh = generateKeypair("fresh");
    const resigned = signReceipt(JSON.parse(archived) as R, fresh.privateKey, "re-signer");
    for (const k of COMMITMENTS) expect(resigned[k], k).toBe(original[k]);
    expect(signedOrder(resigned, fresh.publicKey)).toEqual({ utf8: false, legacy: true });

    const result = verifyReceipt(stored(resigned), fresh.publicKey);
    expect(result.canonical_profile).toBe(LEGACY_RECEIPT_CANONICAL_PROFILE);
    expect(result.errors.filter((e) => /signature|ingerprint|_hash mismatch/.test(e))).toEqual([]);
  });

  it("freshly generated receipts with the same data, and ordinary data, sign §3.1", () => {
    const fresh = generateKeypair("fresh");
    const unicode = signReceipt(newReceipt(true, gatewayParams), fresh.privateKey, "new");
    expect(signedOrder(unicode, fresh.publicKey)).toEqual({ utf8: true, legacy: false });
    const u = verifyReceipt(stored(unicode), fresh.publicKey);
    expect(u.errors).toEqual([]);
    expect(u.canonical_profile).toBe(RECEIPT_CANONICAL_PROFILE);

    const ordinary = signReceipt(
      generateReceipt({
        correlation_id: "ordinary",
        inputs: { query: "q", "é": 1 },
        outputs: { response: "r" },
        checks: [],
        agent_identity: { agent_session_id: "sess" },
      }) as unknown as R,
      fresh.privateKey,
      "new",
    );
    expect(signedOrder(ordinary, fresh.publicKey).utf8).toBe(true);
    const o = verifyReceipt(stored(ordinary), fresh.publicKey);
    expect(o.errors).toEqual([]);
    expect(o.canonical_profile).toBe(RECEIPT_CANONICAL_PROFILE);

    // Re-signing an existing §3.1 receipt stays §3.1.
    const again = signReceipt(stored(unicode), kpB.privateKey, "again");
    expect(signedOrder(again, kpB.publicKey)).toEqual({ utf8: true, legacy: false });
    expect(verifyReceipt(stored(again), kpB.publicKey).valid).toBe(true);
  });

  it("legacy evidence that is not coherent gets the normative §3.1 signature", () => {
    const broken = historicTsReceipt(null, false, gatewayParams);
    broken.receipt_fingerprint = "0".repeat(16);
    const r = signReceipt(broken, kpA.privateKey, "re-signer");
    expect(signedOrder(r, kpA.publicKey)).toEqual({ utf8: true, legacy: false });
    expect(verifyReceipt(stored(r), kpA.publicKey).valid).toBe(false);
  });
});

// ── No combining across profiles ─────────────────────────────────────

describe("evidence is never combined across profiles", () => {
  // §3.1 content hashes + fingerprints, but signature over legacy bytes.
  function currentEvidenceLegacySignature(): R {
    const r = newReceipt();
    return stored(legacyTsSign(r, kpA.privateKey));
  }
  // Legacy content hashes + fingerprints, but signature over §3.1 bytes.
  function legacyEvidenceCurrentSignature(): R {
    const r = historicTsReceipt(null);
    return stored(forcedUtf8Sign(r, kpA.privateKey));
  }

  it("verifyReceipt rejects both mixtures", () => {
    for (const r of [currentEvidenceLegacySignature(), legacyEvidenceCurrentSignature()]) {
      const result = verifyReceipt(r, kpA.publicKey);
      expect(result.valid).toBe(false);
      expect(result.errors.some((e) => e.includes("signature verification FAILED"))).toBe(true);
    }
  });

  it("AARM R5 rejects both mixtures", () => {
    const check = checkR5TamperEvident(
      [currentEvidenceLegacySignature(), legacyEvidenceCurrentSignature()],
      kpA.publicKey,
    );
    expect(check.status).toBe("FAIL");
    expect(check.evidence).toHaveLength(2);
    expect(checkR5TamperEvident([historicTsReceipt(kpA.privateKey)], kpA.publicKey).status).toBe("PASS");
  });
});

// ── Bundle verification ──────────────────────────────────────────────

describe("bundle verification uses one profile for schema, fingerprint and signature", () => {
  let dir: string | null = null;
  afterEach(() => {
    if (dir) rmSync(dir, { recursive: true, force: true });
    dir = null;
  });

  /** Sign a constitution, build the receipt bound to its policy_hash, bundle both. */
  function bundleFor(
    makeReceipt: (ref: { constitution_ref: R }) => R,
    kp: ReturnType<typeof generateKeypair>,
  ): string {
    dir = mkdtempSync(join(tmpdir(), "sanna-unicode-bundle-"));
    const constitution: Constitution = signConstitution(
      {
        schema_version: "1.0.0",
        identity: { agent_name: "unicode-agent", domain: "testing", description: "d", extensions: {} },
        provenance: {
          authored_by: "t@sanna.dev", approved_by: ["t@sanna.dev"], approval_date: "2026-02-22",
          approval_method: "test", change_history: [], signature: null,
        },
        boundaries: [{ id: "B001", description: "Test", category: "scope", severity: "medium" }],
        trust_tiers: { autonomous: [], requires_approval: [], prohibited: [] },
        halt_conditions: [],
        invariants: [{ id: "INV_NO_FABRICATION", rule: "No fabrication", enforcement: "halt", check: null }],
        policy_hash: null,
        authority_boundaries: null,
        trusted_sources: null,
      } as Constitution,
      kp.privateKey,
      "t@sanna.dev",
    );
    const constitutionPath = join(dir, "constitution.yaml");
    saveConstitution(constitution, constitutionPath);
    const publicKeyPath = join(dir, "k.pub");
    writeFileSync(publicKeyPath, exportPublicKeyPem(kp.publicKey));
    const receipt = makeReceipt({
      constitution_ref: { document_id: "unicode-agent/1.0", policy_hash: constitution.policy_hash },
    });
    const receiptPath = join(dir, "receipt.json");
    writeFileSync(receiptPath, JSON.stringify(receipt, null, 2));
    const outputPath = join(dir, "b.zip");
    createBundle({ receiptPath, constitutionPath, publicKeyPath, outputPath });
    return outputPath;
  }

  it("historic TS receipt passes strict bundle verification", () => {
    const result = verifyBundle(bundleFor((ref) => historicTsReceipt(kpA.privateKey, true, ref), kpA), true);
    expect(result.errors).toEqual([]);
    expect(result.valid).toBe(true);
  });

  it("new §3.1 receipt passes strict bundle verification", () => {
    const result = verifyBundle(
      bundleFor((ref) => stored(signReceipt(newReceipt(false, ref), kpA.privateKey, "new-ts")), kpA),
      true,
    );
    expect(result.errors).toEqual([]);
    expect(result.valid).toBe(true);
  });

  it("legacy evidence with a §3.1 signature fails (no cross-profile combination)", () => {
    const mixed = (ref: { constitution_ref: R }): R =>
      stored(forcedUtf8Sign(historicTsReceipt(null, false, ref), kpA.privateKey));
    const strict = verifyBundle(bundleFor(mixed, kpA), true);
    expect(strict.valid).toBe(false);
    const sig = strict.checks.find((c) => c.name === "Receipt signature");
    expect(sig?.passed).toBe(false);
  });

  it("§3.1 evidence with a legacy signature fails", () => {
    const mixed = (ref: { constitution_ref: R }): R =>
      stored(legacyTsSign(newReceipt(false, ref), kpA.privateKey));
    const strict = verifyBundle(bundleFor(mixed, kpA), true);
    expect(strict.valid).toBe(false);
    expect(strict.checks.find((c) => c.name === "Receipt signature")?.passed).toBe(false);
    expect(strict.checks.find((c) => c.name === "Receipt fingerprint")?.passed).toBe(true);
  });
});

// ── Genuine Python fixtures stay on the §3.1 path ─────────────────────

describe("Python-signed fixtures", () => {
  const FIXTURES = resolve(__dirname, "../../../spec/fixtures");
  const pub = loadPublicKey(resolve(FIXTURES, "keypairs/test-author.pub"));
  const dirPath = resolve(FIXTURES, "receipts");
  for (const f of readdirSync(dirPath).filter((n) => n.endsWith(".json"))) {
    it(`${f} verifies under §3.1 without the legacy path`, () => {
      const r = JSON.parse(readFileSync(resolve(dirPath, f), "utf-8")) as R;
      const result = verifyReceipt(r, pub);
      expect(result.errors).toEqual([]);
      expect(result.canonical_profile).toBe(RECEIPT_CANONICAL_PROFILE);
      expect(result.warnings.some((w) => w.startsWith(LEGACY_WARNING))).toBe(false);
    });
  }
});
