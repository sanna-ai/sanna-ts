/**
 * Strict public CLIs (`verify --strict`, `bundle-verify`) on receipts whose
 * property names sort differently under spec §3.1 UTF-8 order and the UTF-16
 * order earlier TypeScript releases used. Historical receipts are reproduced
 * with the unchanged JCS primitives (`hashObj`, `canonicalize`) those
 * releases used for content hashes, fingerprints and signing bytes.
 */

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import type { KeyObject } from "node:crypto";

import {
  canonicalize,
  canonicalizeReceipt,
  hashObj,
  LEGACY_RECEIPT_CANONICAL_PROFILE,
} from "../../core/src/hashing.js";
import { generateKeypair, exportPublicKeyPem, getKeyId, sign, sanitizeForSigning } from "../../core/src/crypto.js";
import { generateReceipt, signReceipt, computeFingerprints } from "../../core/src/receipt.js";
import { signConstitution, saveConstitution } from "../../core/src/constitution.js";
import { createBundle } from "../../core/src/bundle.js";
import type { Constitution } from "../../core/src/types.js";

type R = Record<string, unknown>;

const S = String.fromCodePoint(0x10400); // supplementary plane
const P = String.fromCodePoint(0xe123); // BMP private use; §3.1 sorts it before S, UTF-16 after

function receiptParams(ref: R | undefined) {
  return {
    correlation_id: "cli-unicode",
    inputs: { [S]: "s", [P]: "p", nested: { [S]: 1, [P]: [{ [S]: true, [P]: null }] } },
    outputs: { "10": "ten", "9": "nine", [P]: { [S]: 0, [P]: 1 } },
    // `name` is required by the pinned CheckResult schema (enforced by --strict).
    checks: [{ check_id: "C1", name: "Context Grounding", passed: true, severity: "info", evidence: null }],
    extensions: { "com.example.meta": { [S]: "s", [P]: "p" } },
    agent_identity: { agent_session_id: "sess-cli" },
    ...(ref ? { constitution_ref: ref } : {}),
  };
}

function signWith(r: R, key: KeyObject, serialize: (v: unknown) => string): R {
  const block: R = {
    signature: "",
    key_id: getKeyId(key),
    signed_by: "historic-ts",
    signed_at: "2026-01-15T00:00:00.000Z",
    scheme: "receipt_sig_v1",
  };
  r.receipt_signature = block;
  block.signature = sign(Buffer.from(serialize(sanitizeForSigning(r)), "utf-8"), key);
  return r;
}

/** receipt_sig_v1 over the legacy JCS bytes, as earlier TS releases signed. */
const legacySign = (r: R, key: KeyObject): R => signWith(r, key, canonicalize);
/** receipt_sig_v1 forced over §3.1 bytes, whatever the receipt's evidence (builds mixtures). */
const utf8Sign = (r: R, key: KeyObject): R => signWith(r, key, (v) => canonicalizeReceipt(v));

/** Receipt as an earlier TS release stored it (JCS order everywhere). */
function historic(key: KeyObject | null, ref?: R): R {
  const r = generateReceipt(receiptParams(ref)) as unknown as R;
  r.context_hash = hashObj(r.inputs);
  r.output_hash = hashObj(r.outputs);
  const fp = computeFingerprints(r, LEGACY_RECEIPT_CANONICAL_PROFILE);
  r.receipt_fingerprint = fp.receipt_fingerprint;
  r.full_fingerprint = fp.full_fingerprint;
  if (key) legacySign(r, key);
  return r;
}

async function capture(fn: () => Promise<void>): Promise<{ out: string; exitCode: number }> {
  const logs: string[] = [];
  const origLog = console.log;
  const origErr = console.error;
  console.log = (...a: unknown[]) => logs.push(a.join(" "));
  console.error = () => {};
  process.exitCode = 0;
  try {
    await fn();
  } finally {
    console.log = origLog;
    console.error = origErr;
  }
  const exitCode = Number(process.exitCode ?? 0);
  process.exitCode = 0;
  return { out: logs.join("\n"), exitCode };
}

describe("strict CLIs: receipt Unicode key order", () => {
  let dir: string;
  let kp: ReturnType<typeof generateKeypair>;
  let pubPath: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "sanna-cli-unicode-"));
    kp = generateKeypair("cli");
    pubPath = join(dir, "k.pub");
    writeFileSync(pubPath, exportPublicKeyPem(kp.publicKey));
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  async function verifyStrict(receipt: R) {
    const { runVerify } = await import("../src/commands/verify.js");
    const path = join(dir, "r.json");
    writeFileSync(path, JSON.stringify(receipt, null, 2));
    const { out, exitCode } = await capture(() =>
      runVerify(path, { publicKey: pubPath, strict: true, format: "json" }),
    );
    return { parsed: JSON.parse(out) as { valid: boolean; errors: string[]; warnings: string[] }, exitCode };
  }

  it("verify --strict accepts new §3.1 and historic TS receipts", async () => {
    const fresh = signReceipt(generateReceipt(receiptParams(undefined)) as unknown as R, kp.privateKey, "new");
    const a = await verifyStrict(fresh);
    expect(a.parsed.errors).toEqual([]);
    expect(a.exitCode).toBe(0);

    const b = await verifyStrict(historic(kp.privateKey));
    expect(b.parsed.errors).toEqual([]);
    expect(b.parsed.valid).toBe(true);
    expect(b.exitCode).toBe(0);
    expect(b.parsed.warnings.some((w) => w.startsWith("LEGACY_UTF16_KEY_ORDER"))).toBe(true);

    // Public signer re-signing a stored historic receipt with a fresh key.
    const resignKey = generateKeypair("cli-resign");
    writeFileSync(pubPath, exportPublicKeyPem(resignKey.publicKey));
    const archived = JSON.stringify(historic(generateKeypair("old").privateKey), null, 2);
    const c = await verifyStrict(signReceipt(JSON.parse(archived) as R, resignKey.privateKey, "resign"));
    expect(c.parsed.errors).toEqual([]);
    expect(c.parsed.valid).toBe(true);
    expect(c.exitCode).toBe(0);
  });

  it("verify --strict rejects cross-profile mixtures and unsigned historic receipts", async () => {
    const mixedA = legacySign(generateReceipt(receiptParams(undefined)) as unknown as R, kp.privateKey);
    const mixedB = utf8Sign(historic(null), kp.privateKey);
    for (const r of [mixedA, mixedB, historic(null)]) {
      const { parsed, exitCode } = await verifyStrict(r);
      expect(parsed.valid).toBe(false);
      expect(exitCode).toBe(1);
    }
  });

  it("bundle-verify (strict) accepts a historic TS receipt and rejects a mixture", async () => {
    const { runBundleVerify } = await import("../src/commands/bundle-verify.js");
    const constitution = signConstitution(
      {
        schema_version: "1.0.0",
        identity: { agent_name: "cli-unicode", domain: "testing", description: "d", extensions: {} },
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
    const constitutionPath = join(dir, "c.yaml");
    saveConstitution(constitution, constitutionPath);
    const ref = { document_id: "cli-unicode/1.0", policy_hash: constitution.policy_hash };

    const run = async (receipt: R, name: string) => {
      const receiptPath = join(dir, `${name}.json`);
      writeFileSync(receiptPath, JSON.stringify(receipt, null, 2));
      const outputPath = join(dir, `${name}.zip`);
      createBundle({ receiptPath, constitutionPath, publicKeyPath: pubPath, outputPath });
      const { out, exitCode } = await capture(() => runBundleVerify(outputPath, { json: true }));
      return { parsed: JSON.parse(out) as { valid: boolean; errors: string[] }, exitCode };
    };

    const good = await run(historic(kp.privateKey, ref), "historic");
    expect(good.parsed.errors).toEqual([]);
    expect(good.parsed.valid).toBe(true);
    expect(good.exitCode).toBe(0);

    const bad = await run(utf8Sign(historic(null, ref), kp.privateKey), "mixed");
    expect(bad.parsed.valid).toBe(false);
    expect(bad.exitCode).toBe(1);
  });
});
