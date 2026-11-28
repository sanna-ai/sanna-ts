import { describe, it, expect } from "vitest";
import { createHash } from "node:crypto";
import { EMPTY_HASH, hashContent, hashObj } from "@sanna-ai/core";
import {
  computeInputHash,
  computeJustificationHash,
  computeReasoningHash,
  buildReceiptTriad,
} from "../src/receipt-v2.js";
import type { AuthorityDecision, CheckResult } from "@sanna-ai/core";

describe("computeInputHash", () => {
  it("should produce a deterministic hash", () => {
    const h1 = computeInputHash("search", { query: "test" });
    const h2 = computeInputHash("search", { query: "test" });
    expect(h1).toBe(h2);
  });

  it("should differ for different tool names", () => {
    const h1 = computeInputHash("search", { query: "test" });
    const h2 = computeInputHash("delete", { query: "test" });
    expect(h1).not.toBe(h2);
  });

  it("should differ for different arguments", () => {
    const h1 = computeInputHash("search", { query: "alpha" });
    const h2 = computeInputHash("search", { query: "beta" });
    expect(h1).not.toBe(h2);
  });

  it("orders argument names by UTF-8 bytes (spec §3.1, Python sort_keys)", () => {
    const S = String.fromCodePoint(0x10400); // supplementary plane
    const P = String.fromCodePoint(0xe123); // BMP private use: UTF-8 before S, UTF-16 after
    // json.dumps({...}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    const python = `{"args":{"${P}":{"${P}":2,"${S}":1},"${S}":"s"},"tool":"search"}`;
    const expected = createHash("sha256").update(python, "utf-8").digest("hex");
    expect(computeInputHash("search", { [S]: "s", [P]: { [S]: 1, [P]: 2 } })).toBe(expected);
    expect(computeInputHash("search", { [P]: { [P]: 2, [S]: 1 }, [S]: "s" })).toBe(expected);
  });

  it("matches the spec §7.2 normative example (shared vector with the Python SDK)", () => {
    // Same literal as sanna tests/test_verify_triad.py SPEC_CANONICAL.
    const canonical = '{"args":{"query":"test"},"tool":"API-post-search"}';
    const expected = createHash("sha256").update(canonical, "utf-8").digest("hex");
    expect(
      computeInputHash("API-post-search", { query: "test", _justification: "looking for data" }),
    ).toBe(expected);
    expect(computeInputHash("API-post-search", { query: "test" })).toBe(expected);
  });
});

describe("reasoning_hash (spec §7.2: raw UTF-8 SHA-256 of _justification)", () => {
  // Fixed vectors. `utf8` is the expected UTF-8 encoding written out by hand,
  // so the digest oracle does not depend on the string under test. Compare
  // with Python: hashlib.sha256(s.encode("utf-8")).hexdigest().
  const VECTORS: ReadonlyArray<{ name: string; input: string | undefined; utf8: string }> = [
    { name: "absent", input: undefined, utf8: "" },
    { name: "empty", input: "", utf8: "" },
    { name: "ascii", input: "catalog entry", utf8: "636174616c6f6720656e747279" },
    {
      // Leading/trailing spaces, decomposed e + U+0301 (non-NFC), CRLF, U+1F642.
      name: "non-normalized unicode",
      input: "  Café\r\n\u{1f642}  ",
      utf8: "202043616665cc810d0af09f99822020",
    },
  ];
  const sha256Hex = (hex: string): string =>
    createHash("sha256").update(Buffer.from(hex, "hex")).digest("hex");

  it("empty / absent digest is SHA-256 of empty bytes", () => {
    expect(computeJustificationHash(undefined)).toBe(EMPTY_HASH);
    expect(computeJustificationHash("")).toBe(EMPTY_HASH);
    expect(EMPTY_HASH).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  });

  for (const v of VECTORS) {
    it(`vector: ${v.name}`, () => {
      if (v.input !== undefined) {
        expect(Buffer.from(v.input, "utf-8").toString("hex")).toBe(v.utf8);
      }
      const expected = sha256Hex(v.utf8);
      const digest = computeJustificationHash(v.input);
      expect(digest).toMatch(/^[0-9a-f]{64}$/);
      expect(digest).toBe(expected);
    });
  }

  it("applies no NFC, trimming or line-ending transformation", () => {
    const raw = "  Café\r\n\u{1f642}  ";
    const digest = computeJustificationHash(raw);
    expect(digest).not.toBe(hashContent(raw));
    expect(digest).not.toBe(computeJustificationHash(raw.normalize("NFC")));
    expect(digest).not.toBe(computeJustificationHash(raw.trim()));
    expect(digest).not.toBe(computeJustificationHash(raw.replace(/\r\n/g, "\n")));
    expect(digest).not.toBe(hashObj(raw));
  });

  it("computeReasoningHash keeps its public call shape and returns the raw digest", () => {
    const allow: AuthorityDecision = {
      decision: "allow",
      reason: "Allowed by policy",
      boundary_type: "can_execute",
    };
    const halt: AuthorityDecision = {
      decision: "halt",
      reason: "Denied",
      boundary_type: "cannot_execute",
    };
    const checks: CheckResult[] = [
      { check_id: "C1", passed: true, severity: "medium", evidence: null },
    ];
    for (const v of VECTORS) {
      const expected = sha256Hex(v.utf8);
      expect(computeReasoningHash(allow, checks, v.input)).toBe(expected);
      expect(computeReasoningHash(halt, [], v.input)).toBe(expected);
    }
    // Two-argument form (no justification) still compiles and hashes empty bytes.
    expect(computeReasoningHash(allow, checks)).toBe(EMPTY_HASH);
  });
});

describe("buildReceiptTriad", () => {
  it("should combine two hashes and derive action_hash + context_limitation", () => {
    // SAN-848: action_hash is always derived (== input_hash) at the gateway
    // boundary; there is no independent action_hash input anymore.
    const triad = buildReceiptTriad("aaa", "bbb");
    expect(triad.input_hash).toBe("aaa");
    expect(triad.reasoning_hash).toBe("bbb");
    expect(triad.action_hash).toBe("aaa");
    expect(triad.context_limitation).toBe("gateway_boundary");
  });

  it("should produce a full triad from computed hashes", () => {
    const inputHash = computeInputHash("search", { q: "test" });
    const reasoningHash = computeJustificationHash("catalog entry");
    const triad = buildReceiptTriad(inputHash, reasoningHash);

    expect(triad.input_hash).toBeTruthy();
    expect(triad.reasoning_hash).toBe(reasoningHash);
    expect(triad.action_hash).toBeTruthy();
    expect(triad.action_hash).toBe(triad.input_hash);
    expect(triad.context_limitation).toBe("gateway_boundary");
    // All should be valid hex hashes
    expect(triad.input_hash).toMatch(/^[a-f0-9]+$/);
  });
});
