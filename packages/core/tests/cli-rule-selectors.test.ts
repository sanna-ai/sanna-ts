/**
 * CLI session manifest rule selectors and anomaly matching (spec Section 2.20.4).
 *
 * The manifest writer must never list one token in both patterns_delivered and
 * patterns_suppressed (strict verifiers reject that), and a
 * cli_invocation_anomaly must be keyed on the evaluator's first-matching rule,
 * not on the bare executable.
 *
 * VECTORS are loaded from the shared protocol fixture
 * spec/fixtures/cli-rule-selector-vectors.json, so the expected values are
 * the same bytes the Python SDK checks.
 */

import { describe, it, expect, afterEach, beforeEach } from "vitest";
import { createRequire } from "node:module";
import { generateKeyPairSync } from "node:crypto";
import * as path from "node:path";
import * as fs from "node:fs";

import { patchChildProcess, unpatchChildProcess } from "../src/interceptors/index.js";
import { evaluateCliAuthority } from "../src/interceptors/cli-authority.js";
import { parseConstitution } from "../src/constitution.js";
import { hashContent } from "../src/hashing.js";
import { cliRuleSelectors, generateManifest, suppressedCliRuleSelectors } from "../src/manifest.js";
import { verifyInvocationAnomalyReceipt, verifySessionManifestReceipt } from "../src/verifier-manifest.js";
import { verifyReceipt } from "../src/verifier.js";
import type { CliCommand, Constitution, Receipt, ReceiptSink, SinkResult } from "../src/types.js";

const require_ = createRequire(import.meta.url);

// ── Shared vectors (protocol fixture) ────────────────────────────────

type Cmd = Record<string, string>;

function cmd(id: string, binary: string, authority: string, argvPattern?: string): Cmd {
  const c: Cmd = { id, binary, authority };
  if (argvPattern !== undefined) c.argv_pattern = argvPattern;
  return c;
}

function constitutionDict(commands: Cmd[], mode = "strict", visibility?: string): Record<string, unknown> {
  const ab: Record<string, unknown> = { cannot_execute: [], must_escalate: [], can_execute: [] };
  if (visibility !== undefined) ab.escalation_visibility = visibility;
  return {
    sanna_constitution: "1.0.0",
    identity: { agent_name: "crs-test", domain: "testing" },
    provenance: {
      authored_by: "test-author@sanna.dev",
      approved_by: ["test-author@sanna.dev"],
      approval_date: "2026-11-28",
      approval_method: "test-fixture",
    },
    boundaries: [{ id: "B001", description: "test", category: "scope", severity: "high" }],
    authority_boundaries: ab,
    cli_permissions: { mode, commands },
  };
}

interface Vector {
  id: string;
  input: { constitution: Record<string, unknown> };
  expected_cli_surface: {
    patterns_delivered: string[];
    patterns_suppressed: string[];
    suppression_reasons: Record<string, string>;
    mode: string;
  };
  expected_cli_surface_redacted?: Record<string, unknown>;
  invocations: Array<{
    binary: string;
    argv: string[];
    expected_selector: string | null;
    expected_listing: "delivered" | "suppressed" | null;
  }>;
}

const VECTORS_PATH = path.resolve(import.meta.dirname, "../../../spec/fixtures/cli-rule-selector-vectors.json");
const VECTORS: Vector[] = JSON.parse(fs.readFileSync(VECTORS_PATH, "utf-8")).vectors;

const QUALIFIED_TOKEN = /^(?:[A-Za-z0-9._~-]+)?\/(?:0|[1-9][0-9]*)$/;

/** Code point order (Python's str order), as opposed to JS UTF-16 order. */
function byCodePoint(a: string, b: string): number {
  const x = Array.from(a, (c) => c.codePointAt(0)!);
  const y = Array.from(b, (c) => c.codePointAt(0)!);
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    if (x[i] !== y[i]) return x[i] - y[i];
  }
  return x.length - y.length;
}

function strictFails(cli: Record<string, unknown>): unknown[] {
  return verifySessionManifestReceipt(manifestReceipt(cli)).filter((c) => c.status === "FAIL");
}

describe("CLI rule selector vectors (spec 2.20.4)", () => {
  it("loads the shared fixture", () => {
    expect(VECTORS.length).toBeGreaterThanOrEqual(9);
  });

  for (const vec of VECTORS) {
    it(`${vec.id}: cli surface`, () => {
      const cons = parseConstitution(vec.input.constitution);
      const surface = generateManifest(cons, undefined, ["cli"]).surfaces.cli!;
      expect(surface).toEqual(vec.expected_cli_surface);
      const delivered = new Set(surface.patterns_delivered);
      expect(surface.patterns_suppressed.filter((s) => delivered.has(s))).toEqual([]);
      expect(Object.keys(surface.suppression_reasons).sort()).toEqual([...surface.patterns_suppressed].sort());
      // The unchanged strict reader accepts the shared golden (the Python
      // suite checks the same bytes with the Python reader).
      expect(strictFails(surface as unknown as Record<string, unknown>)).toEqual([]);
      for (const list of [surface.patterns_delivered, surface.patterns_suppressed]) {
        // UTF-16 (JS) and code point (Python) orders agree.
        expect([...list].sort(byCodePoint)).toEqual(list);
        // Every qualified token is unreserved ASCII (canonicalization-invariant).
        for (const token of list) {
          if (token.includes("/")) expect(token).toMatch(QUALIFIED_TOKEN);
        }
      }
    });

    if (vec.expected_cli_surface_redacted !== undefined) {
      it(`${vec.id}: redacted cli surface`, () => {
        const cons = parseConstitution(vec.input.constitution);
        expect(generateManifest(cons, undefined, ["cli"], "redacted").surfaces.cli)
          .toEqual(vec.expected_cli_surface_redacted);
      });
    }

    it(`${vec.id}: evaluator first match resolves to listed selector`, () => {
      // Reuses the evaluator's own match (command_index); no second matcher.
      const cons = parseConstitution(vec.input.constitution);
      const selectors = cliRuleSelectors(cons);
      for (const { binary, argv, expected_selector: wantSelector, expected_listing: wantListing } of vec.invocations) {
        const decision = evaluateCliAuthority(binary, argv, cons);
        if (wantSelector === null) {
          expect(decision.command_index).toBeUndefined();
          continue;
        }
        const { selector, suppressionReason } = selectors[decision.command_index!];
        expect(selector).toBe(wantSelector);
        const listing = suppressionReason === null ? "delivered" : "suppressed";
        expect(listing).toBe(wantListing);
        expect(vec.expected_cli_surface[`patterns_${listing}`]).toContain(selector);
      }
    });
  }

  it("CRS-001 hashes_only cli surface", () => {
    const vec = VECTORS.find((v) => v.id.startsWith("CRS-001-"))!;
    const cons = parseConstitution(vec.input.constitution);
    const surface = generateManifest(cons, undefined, ["cli"], "hashes_only").surfaces.cli!;
    expect(surface.patterns_delivered).toEqual([hashContent("echo/0"), hashContent("ls")].sort());
    expect(surface.patterns_suppressed).toEqual([hashContent("echo/1")]);
    expect(surface.suppression_reasons).toEqual({ [hashContent("echo/1")]: "cannot_execute" });
  });
});

// ── Selector identity: ids and literal names never collide ───────────

function withCommands(commands: CliCommand[]): Constitution {
  // Bypasses validation (unsupported inputs) by replacing parsed commands.
  const base = parseConstitution(constitutionDict([cmd("seed", "echo", "can_execute")]));
  return { ...base, cli_permissions: { ...base.cli_permissions!, commands } };
}

const NFC_E = "é";
const NFD_E = "é";

describe("CLI rule selector identity", () => {
  it("does not depend on rule ids (repeated or omitted)", () => {
    const cons = withCommands([
      { id: "", binary: "echo", authority: "can_execute", argv_pattern: "--preview*" },
      { id: "", binary: "echo", authority: "cannot_execute", argv_pattern: "--apply*" },
      { id: "dup", binary: "echo", authority: "can_execute", argv_pattern: "--list*" },
      { id: "dup", binary: "echo", authority: "cannot_execute", argv_pattern: "--purge*" },
    ]);
    expect(cliRuleSelectors(cons).map((s) => s.selector)).toEqual(["echo/0", "echo/1", "echo/2", "echo/3"]);
    expect([...suppressedCliRuleSelectors(cons)]).toEqual([[1, "echo/1"], [3, "echo/3"]]);
    expect(evaluateCliAuthority("echo", ["--purge"], cons).command_index).toBe(3);
  });

  it("validation rejects repeated or omitted ids and separator binaries", () => {
    expect(() => parseConstitution(constitutionDict([cmd("a", "echo", "can_execute"), cmd("a", "ls", "can_execute")]))).toThrow();
    expect(() => parseConstitution(constitutionDict([cmd("", "echo", "can_execute")]))).toThrow();
    expect(() => parseConstitution(constitutionDict([cmd("a", "echo/1", "can_execute")]))).toThrow();
  });

  it("qualifies an unvalidated separator binary so it never equals a selector", () => {
    const cons = withCommands([
      { id: "r0", binary: "echo", authority: "can_execute", argv_pattern: "--preview*" },
      { id: "r1", binary: "echo", authority: "cannot_execute", argv_pattern: "--apply*" },
      { id: "r2", binary: "echo/1", authority: "can_execute" },
    ]);
    const selectors = cliRuleSelectors(cons).map((s) => s.selector);
    expect(selectors).toEqual(["echo/0", "echo/1", "/2"]);
    expect(new Set(selectors).size).toBe(selectors.length);
  });

  it("names outside unreserved ASCII (NFC/NFD pair, '+') are index-only; hashes_only stays disjoint", () => {
    const cons = parseConstitution(constitutionDict([
      cmd("nfc-ok", NFC_E, "can_execute", "--ok*"),
      cmd("nfc-no", NFC_E, "cannot_execute", "--no*"),
      cmd("nfd-ok", NFD_E, "can_execute", "--ok*"),
      cmd("nfd-no", NFD_E, "cannot_execute", "--no*"),
      cmd("cpp-ok", "c++", "can_execute", "--ok*"),
      cmd("cpp-no", "c++", "cannot_execute", "--no*"),
    ]));
    expect(cliRuleSelectors(cons).map((s) => s.selector)).toEqual(["/0", "/1", "/2", "/3", "/4", "/5"]);
    expect(evaluateCliAuthority(NFD_E, ["--no"], cons).command_index).toBe(3);
    const hashed = generateManifest(cons, undefined, ["cli"], "hashes_only").surfaces.cli!;
    expect(new Set(hashed.patterns_delivered).size).toBe(3);
    expect(new Set(hashed.patterns_suppressed).size).toBe(3);
    expect(hashed.patterns_suppressed.filter((h) => hashed.patterns_delivered.includes(h))).toEqual([]);
    expect(strictFails(hashed as unknown as Record<string, unknown>)).toEqual([]);
  });

  it("same-listing rules of a non-portable name are index-only", () => {
    const cons = parseConstitution(constitutionDict([
      cmd("a", "\u{10000}", "cannot_execute", "--apply*"),
      cmd("b", "\u{10000}", "cannot_execute", "--purge*"),
    ]));
    expect(cliRuleSelectors(cons)).toEqual([
      { selector: "/0", suppressionReason: "cannot_execute" },
      { selector: "/1", suppressionReason: "cannot_execute" },
    ]);
  });

  it("singleton allowed U+10000 and U+E001 are index-only, so both sort orders agree", () => {
    // Bare, U+10000 sorts before U+E001 by UTF-16 code unit but after it by
    // code point; the index-only tokens are ASCII.
    const cons = parseConstitution(constitutionDict([
      cmd("sup-only", "\u{10000}", "can_execute"),
      cmd("pua-only", "", "can_execute"),
    ]));
    expect(cliRuleSelectors(cons).map((s) => s.selector)).toEqual(["/0", "/1"]);
    const surface = generateManifest(cons, undefined, ["cli"]).surfaces.cli!;
    expect(surface).toEqual({ patterns_delivered: ["/0", "/1"], patterns_suppressed: [], suppression_reasons: {}, mode: "strict" });
    expect([...surface.patterns_delivered].sort(byCodePoint)).toEqual(surface.patterns_delivered);
    expect(strictFails(surface as unknown as Record<string, unknown>)).toEqual([]);
    expect(evaluateCliAuthority("", [], cons).command_index).toBe(1);
  });

  it("singleton NFC allow and NFD deny stay disjoint under hashes_only", () => {
    // Bare, both spellings canonicalize to one hash and would overlap.
    const cons = parseConstitution(constitutionDict([
      cmd("nfc-ok", NFC_E, "can_execute"),
      cmd("nfd-no", NFD_E, "cannot_execute"),
    ]));
    expect(cliRuleSelectors(cons).map((s) => s.selector)).toEqual(["/0", "/1"]);
    expect(evaluateCliAuthority(NFD_E, [], cons).command_index).toBe(1);
    const hashed = generateManifest(cons, undefined, ["cli"], "hashes_only").surfaces.cli!;
    expect(hashed.patterns_delivered).toEqual([hashContent("/0")]);
    expect(hashed.patterns_suppressed).toEqual([hashContent("/1")]);
    expect(hashed.suppression_reasons).toEqual({ [hashContent("/1")]: "cannot_execute" });
    expect(strictFails(hashed as unknown as Record<string, unknown>)).toEqual([]);
  });
});

// ── Suppression reasons: every valid literal key is an own entry ─────

describe("CLI suppression reasons for an Object.prototype executable name", () => {
  // `__proto__` is a valid executable name; it must be recorded as its own
  // key, not assigned into an object prototype.
  const cons = (): Constitution => parseConstitution(constitutionDict([
    cmd("proto-no", "__proto__", "cannot_execute"),
    cmd("ls-any", "ls", "can_execute"),
  ]));

  it("full: own entry survives JSON and the strict reader", () => {
    const surface = generateManifest(cons(), undefined, ["cli"]).surfaces.cli!;
    expect(surface.patterns_delivered).toEqual(["ls"]);
    expect(surface.patterns_suppressed).toEqual(["__proto__"]);
    expect(Object.entries(surface.suppression_reasons)).toEqual([["__proto__", "cannot_execute"]]);
    const parsed = JSON.parse(JSON.stringify(manifestReceipt(surface as unknown as Record<string, unknown>)));
    const cli = parsed.extensions["com.sanna.manifest"].surfaces.cli;
    expect(Object.entries(cli.suppression_reasons)).toEqual([["__proto__", "cannot_execute"]]);
    expect(verifySessionManifestReceipt(parsed).filter((c) => c.status === "FAIL")).toEqual([]);
  });

  it("redacted: aggregate carries the declared reason", () => {
    expect(generateManifest(cons(), undefined, ["cli"], "redacted").surfaces.cli).toEqual({
      patterns_delivered: ["<redacted>"],
      patterns_suppressed: ["<redacted>"],
      aggregate_suppression_reasons: ["cannot_execute"],
      mode: "strict",
    });
  });

  it("hashes_only: hashed key carries the declared reason", () => {
    const hashed = generateManifest(cons(), undefined, ["cli"], "hashes_only").surfaces.cli!;
    expect(hashed.patterns_suppressed).toEqual([hashContent("__proto__")]);
    expect(Object.entries(hashed.suppression_reasons)).toEqual([[hashContent("__proto__"), "cannot_execute"]]);
    expect(strictFails(hashed as unknown as Record<string, unknown>)).toEqual([]);
  });
});

// ── Readers: historical bytes keep their outcome ─────────────────────

function manifestReceipt(cli: Record<string, unknown>): Record<string, unknown> {
  return {
    event_type: "session_manifest",
    extensions: { "com.sanna.manifest": { version: "0.1", composition_basis: "static", surfaces: { cli } } },
    constitution_ref: { policy_hash: "a".repeat(64) },
    enforcement_surface: "cli_interceptor",
  };
}

describe("CLI manifest readers (unchanged)", () => {
  it("historical overlapping cli manifest is still rejected", () => {
    const fails = verifySessionManifestReceipt(manifestReceipt({
      patterns_delivered: ["echo"], patterns_suppressed: ["echo"],
      suppression_reasons: { echo: "cannot_execute" }, mode: "strict",
    })).filter((c) => c.status === "FAIL");
    expect(fails.map((c) => c.name)).toEqual(["manifest_no_overlap_delivered_suppressed"]);
  });

  it("historical bare cli manifest is still valid", () => {
    const fails = verifySessionManifestReceipt(manifestReceipt({
      patterns_delivered: ["git", "ls"], patterns_suppressed: ["rm"],
      suppression_reasons: { rm: "cannot_execute" }, mode: "strict",
    })).filter((c) => c.status === "FAIL");
    expect(fails).toEqual([]);
  });
});

// ── Public entry points: patchChildProcess + ordinary child_process ──

const yamlFor = (commands: string, mode: string, visibility: string): string => `
sanna_constitution: "0.1.0"
identity:
  agent_name: cli-selector-test-agent
  domain: testing
  description: CLI rule selector tests
provenance:
  authored_by: test-author
  approved_by:
    - test-approver
  approval_date: "2026-11-28"
  approval_method: manual
boundaries:
  - id: B001
    description: Test boundary
    category: scope
    severity: info
authority_boundaries:
  cannot_execute: []
  must_escalate: []
  can_execute: []
  default_escalation: log
  escalation_visibility: ${visibility}
  anomaly_tracking:
    cli: true
    http: false
cli_permissions:
  mode: ${mode}
  justification_required: false
  commands:
${commands}
  invariants:
    - id: inv-preview-held
      description: Previewing held notes is halted
      verdict: halt
      pattern: "--preview held"
`;

const PREVIEW_APPLY_YAML = `    - id: echo-preview
      binary: echo
      authority: can_execute
      argv_pattern: "--preview*"
    - id: echo-apply
      binary: echo
      authority: cannot_execute
      argv_pattern: "--apply*"`;

const APPLY_ONLY_YAML = `    - id: echo-apply
      binary: echo
      authority: cannot_execute
      argv_pattern: "--apply*"`;

const ESCALATE_YAML = `    - id: echo-apply
      binary: echo
      authority: must_escalate
      argv_pattern: "--apply*"
    - id: echo-any
      binary: echo
      authority: can_execute
      argv_pattern: "*"`;

// YAML escapes keep this file ASCII; the loader yields U+10000 and U+E001.
const NON_ASCII_YAML = `    - id: sup-preview
      binary: "\\U00010000"
      authority: can_execute
      argv_pattern: "--preview*"
    - id: sup-apply
      binary: "\\U00010000"
      authority: cannot_execute
      argv_pattern: "--apply*"
    - id: pua-preview
      binary: "\\uE001"
      authority: can_execute
      argv_pattern: "--preview*"
    - id: pua-apply
      binary: "\\uE001"
      authority: cannot_execute
      argv_pattern: "--apply*"`;

// Distinctive runtime argument: must never appear in anomaly evidence.
const ARG_TOKEN = "notes-7f3a.txt";

class TestSink implements ReceiptSink {
  receipts: Receipt[] = [];
  async store(receipt: Receipt): Promise<SinkResult> {
    this.receipts.push(receipt);
    return { success: true, receiptId: receipt.receipt_id };
  }
  of(eventType: string): Record<string, unknown>[] {
    return this.receipts.filter((r) => r.event_type === eventType) as unknown as Record<string, unknown>[];
  }
}

let tempDir: string;

beforeEach(() => {
  tempDir = fs.mkdtempSync("/tmp/sanna-test-cli-selectors-");
});

afterEach(() => {
  unpatchChildProcess();
  fs.rmSync(tempDir, { recursive: true, force: true });
});

async function patch(
  commands: string,
  opts: { mode?: string; visibility?: string; contentMode?: "full" | "redacted" | "hashes_only" } = {},
): Promise<TestSink> {
  const constitutionPath = path.join(tempDir, "cli-selectors.yaml");
  fs.writeFileSync(constitutionPath, yamlFor(commands, opts.mode ?? "strict", opts.visibility ?? "visible"));
  const sink = new TestSink();
  await patchChildProcess({ constitutionPath, sink, agentId: "test-agent", contentMode: opts.contentMode });
  return sink;
}

function cliSurface(sink: TestSink): Record<string, unknown> {
  const [manifest] = sink.of("session_manifest");
  return ((manifest.extensions as Record<string, any>)["com.sanna.manifest"].surfaces.cli) as Record<string, unknown>;
}

// Synchronous entry points: allowed calls return, blocked calls throw ENOENT.
const SYNC_ENTRY_POINTS: Record<string, (argv: string[]) => unknown> = {
  execFileSync: (argv) => require_("node:child_process").execFileSync("echo", argv),
  spawnSync: (argv) => require_("node:child_process").spawnSync("echo", argv),
  execSync: (argv) => require_("node:child_process").execSync(`echo ${argv.join(" ")}`),
};

// Asynchronous direct-argv entry points: blocked calls throw ENOENT (spawn)
// or report it to the callback (execFile).
const BLOCKED_ASYNC_ENTRY_POINTS: Record<string, (argv: string[]) => Promise<unknown>> = {
  spawn: async (argv) => require_("node:child_process").spawn("echo", argv),
  execFile: (argv) => new Promise((resolve, reject) => {
    require_("node:child_process").execFile("echo", argv, (err: Error | null) => (err ? reject(err) : resolve(null)));
  }),
};

describe("patchChildProcess — CLI rule selectors", () => {
  for (const contentMode of [undefined, "redacted", "hashes_only"] as const) {
    it(`stored manifest passes the strict verifier (${contentMode ?? "unset"})`, async () => {
      const sink = await patch(PREVIEW_APPLY_YAML, { contentMode });
      const [manifest] = sink.of("session_manifest");
      expect(verifySessionManifestReceipt(manifest).filter((c) => c.status === "FAIL")).toEqual([]);
      const cli = cliSurface(sink);
      if (contentMode === undefined) {
        expect(cli.patterns_delivered).toEqual(["echo/0"]);
        expect(cli.patterns_suppressed).toEqual(["echo/1"]);
      } else if (contentMode === "hashes_only") {
        expect(cli.patterns_suppressed).toEqual([hashContent("echo/1")]);
      }
    });
  }

  for (const [name, call] of Object.entries(SYNC_ENTRY_POINTS)) {
    it(`${name}: allowed preview is not an anomaly`, async () => {
      const sink = await patch(PREVIEW_APPLY_YAML);
      call(["--preview", ARG_TOKEN]);
      expect(sink.of("cli_invocation_allowed")).toHaveLength(1);
      expect(sink.of("cli_invocation_anomaly")).toHaveLength(0);
    });
  }

  it("execFile (callback): allowed preview is not an anomaly", async () => {
    const sink = await patch(PREVIEW_APPLY_YAML);
    await new Promise((resolve, reject) => {
      require_("node:child_process").execFile("echo", ["--preview", ARG_TOKEN], (err: Error | null) => (err ? reject(err) : resolve(null)));
    });
    expect(sink.of("cli_invocation_allowed")).toHaveLength(1);
    expect(sink.of("cli_invocation_anomaly")).toHaveLength(0);
  });

  const blocked: Record<string, (argv: string[]) => Promise<unknown>> = {
    ...Object.fromEntries(Object.entries(SYNC_ENTRY_POINTS).map(([k, f]) => [k, async (argv: string[]) => f(argv)])),
    ...BLOCKED_ASYNC_ENTRY_POINTS,
  };
  for (const [name, call] of Object.entries(blocked)) {
    it(`${name}: denied apply emits an anomaly naming the matched rule`, async () => {
      const sink = await patch(PREVIEW_APPLY_YAML);
      const [manifest] = sink.of("session_manifest");
      await expect(call(["--apply", ARG_TOKEN])).rejects.toMatchObject({ code: "ENOENT" });

      const anomalies = sink.of("cli_invocation_anomaly");
      expect(anomalies).toHaveLength(1);
      expect(sink.of("cli_invocation_halted")).toHaveLength(0);
      const anomaly = anomalies[0];
      const ext = (anomaly.extensions as Record<string, any>)["com.sanna.anomaly"];
      expect(ext.attempted_command).toBe("echo/1");
      expect((anomaly.inputs as Record<string, unknown>).query).toBe("subprocess name=echo/1");
      expect(anomaly.parent_receipts).toEqual([manifest.full_fingerprint]);
      expect(JSON.stringify(anomaly)).not.toContain(ARG_TOKEN);
      const fails = verifyInvocationAnomalyReceipt(anomaly, sink.receipts as unknown as Record<string, unknown>[])
        .filter((c) => c.status === "FAIL");
      expect(fails).toEqual([]);
    });
  }

  it("unmatched args under the strict default are halted, not an anomaly", async () => {
    const sink = await patch(PREVIEW_APPLY_YAML);
    expect(() => SYNC_ENTRY_POINTS.execFileSync(["--status"])).toThrow();
    expect(sink.of("cli_invocation_halted")).toHaveLength(1);
    expect(sink.of("cli_invocation_anomaly")).toHaveLength(0);
  });

  it("invariant halt over a delivered rule is not an anomaly", async () => {
    const sink = await patch(PREVIEW_APPLY_YAML);
    expect(() => SYNC_ENTRY_POINTS.execFileSync(["--preview", "held"])).toThrow();
    expect(sink.of("cli_invocation_halted")).toHaveLength(1);
    expect(sink.of("cli_invocation_anomaly")).toHaveLength(0);
  });

  for (const contentMode of ["redacted", "hashes_only"] as const) {
    it(`${contentMode}: anomaly evidence matches the manifest entry, no raw argv`, async () => {
      const sink = await patch(PREVIEW_APPLY_YAML, { contentMode });
      expect(() => SYNC_ENTRY_POINTS.execFileSync(["--apply", ARG_TOKEN])).toThrow();
      const [anomaly] = sink.of("cli_invocation_anomaly");
      const attempted = (anomaly.extensions as Record<string, any>)["com.sanna.anomaly"].attempted_command;
      if (contentMode === "redacted") {
        expect(attempted).toBe("<redacted>");
      } else {
        expect(attempted).toBe(hashContent("echo/1"));
        expect(cliSurface(sink).patterns_suppressed).toContain(attempted);
      }
      expect((anomaly.inputs as Record<string, unknown>).query).toBe(`subprocess name=${attempted}`);
      expect(JSON.stringify(anomaly)).not.toContain(ARG_TOKEN);
      const fails = verifyInvocationAnomalyReceipt(anomaly, sink.receipts as unknown as Record<string, unknown>[])
        .filter((c) => c.status === "FAIL");
      expect(fails).toEqual([]);
    });
  }

  it("non-ASCII names: loaded policy, stored manifest and anomaly use index-only tokens", async () => {
    const sink = await patch(NON_ASCII_YAML);
    const [manifest] = sink.of("session_manifest");
    expect(cliSurface(sink).patterns_delivered).toEqual(["/0", "/2"]);
    expect(cliSurface(sink).patterns_suppressed).toEqual(["/1", "/3"]);
    expect(verifySessionManifestReceipt(manifest).filter((c) => c.status === "FAIL")).toEqual([]);

    expect(() => require_("node:child_process").execFileSync("\u{10000}", ["--apply", ARG_TOKEN])).toThrow();
    const anomalies = sink.of("cli_invocation_anomaly");
    expect(anomalies).toHaveLength(1);
    expect((anomalies[0].extensions as Record<string, any>)["com.sanna.anomaly"].attempted_command).toBe("/1");
    expect(anomalies[0].parent_receipts).toEqual([manifest.full_fingerprint]);
    const fails = verifyInvocationAnomalyReceipt(anomalies[0], sink.receipts as unknown as Record<string, unknown>[])
      .filter((c) => c.status === "FAIL");
    expect(fails).toEqual([]);
  });

  describe("single conditional rule, permissive default", () => {
    it("manifest keeps the historical bare token", async () => {
      const sink = await patch(APPLY_ONLY_YAML, { mode: "permissive" });
      expect(cliSurface(sink).patterns_suppressed).toEqual(["echo"]);
      expect(cliSurface(sink).patterns_delivered).toEqual([]);
    });

    it("default-allowed args: no false anomaly", async () => {
      const sink = await patch(APPLY_ONLY_YAML, { mode: "permissive" });
      SYNC_ENTRY_POINTS.spawnSync(["--preview", ARG_TOKEN]);
      expect(sink.of("cli_invocation_allowed")).toHaveLength(1);
      expect(sink.of("cli_invocation_anomaly")).toHaveLength(0);
    });

    it("invariant halt under the default: no false anomaly", async () => {
      const sink = await patch(APPLY_ONLY_YAML, { mode: "permissive" });
      expect(() => SYNC_ENTRY_POINTS.spawnSync(["--preview", "held"])).toThrow();
      expect(sink.of("cli_invocation_halted")).toHaveLength(1);
      expect(sink.of("cli_invocation_anomaly")).toHaveLength(0);
    });

    it("matched deny is an anomaly with the bare token", async () => {
      const sink = await patch(APPLY_ONLY_YAML, { mode: "permissive" });
      expect(() => SYNC_ENTRY_POINTS.spawnSync(["--apply", ARG_TOKEN])).toThrow();
      const [anomaly] = sink.of("cli_invocation_anomaly");
      expect((anomaly.extensions as Record<string, any>)["com.sanna.anomaly"].attempted_command).toBe("echo");
    });
  });

  // TypeScript behavior: in enforce mode a blocked must_escalate invocation
  // whose matched rule is suppressed is an anomaly (the Python SDK instead
  // keeps raising PermissionError with a cli_invocation_escalated receipt).
  describe("escalation visibility", () => {
    it("suppressed: blocked escalation is an anomaly naming the escalate rule", async () => {
      const sink = await patch(ESCALATE_YAML, { visibility: "suppressed" });
      expect(cliSurface(sink).patterns_suppressed).toEqual(["echo/0"]);
      expect(cliSurface(sink).patterns_delivered).toEqual(["echo/1"]);
      expect(() => SYNC_ENTRY_POINTS.execFileSync(["--apply", ARG_TOKEN])).toThrow();
      const [anomaly] = sink.of("cli_invocation_anomaly");
      expect((anomaly.extensions as Record<string, any>)["com.sanna.anomaly"].attempted_command).toBe("echo/0");
    });

    it("visible: blocked escalation is an escalated receipt, not an anomaly", async () => {
      const sink = await patch(ESCALATE_YAML, { visibility: "visible" });
      expect(cliSurface(sink).patterns_delivered).toEqual(["echo"]);
      expect(() => SYNC_ENTRY_POINTS.execFileSync(["--apply", ARG_TOKEN])).toThrow();
      expect(sink.of("cli_invocation_escalated")).toHaveLength(1);
      expect(sink.of("cli_invocation_anomaly")).toHaveLength(0);
    });
  });
});

// ── Omitted cli_permissions under an activated CLI interceptor ───────
//
// The evaluator allows every invocation when the block is omitted, so the
// active interceptor's manifest describes that permissive default exactly as
// a declared empty permissive block (never as a declared empty strict one).
// Generic generateManifest callers keep omitting the undeclared surface.

function withoutCliBlock(): Constitution {
  const dict = constitutionDict([]);
  delete dict.cli_permissions;
  return parseConstitution(dict);
}

const NO_CLI_YAML = `
sanna_constitution: "0.1.0"
identity:
  agent_name: cli-selector-no-cli-agent
  domain: testing
  description: Policy without a cli_permissions block
provenance:
  authored_by: test-author
  approved_by:
    - test-approver
  approval_date: "2026-11-28"
  approval_method: manual
boundaries:
  - id: B001
    description: Test boundary
    category: scope
    severity: info
authority_boundaries:
  cannot_execute:
    - delete_database
  must_escalate: []
  can_execute:
    - query_database
`;

describe("omitted cli_permissions with an activated CLI interceptor", () => {
  for (const contentMode of [undefined, "redacted", "hashes_only"] as const) {
    const label = contentMode ?? "full";

    it(`${label}: implicit block reads as declared empty permissive, not strict`, () => {
      const implicit = withoutCliBlock();
      expect(implicit.cli_permissions).toBeNull();
      expect(evaluateCliAuthority("anything", [], implicit).decision).toBe("allow");
      const cli = (cons: Constitution, active?: boolean) =>
        generateManifest(cons, undefined, ["cli"], contentMode,
          active === undefined ? undefined : { cliInterceptorActive: active }).surfaces.cli;

      // Generic callers: unrequested default output unchanged.
      expect(cli(implicit)).toBeUndefined();
      expect(cli(implicit, false)).toBeUndefined();
      expect(generateManifest(implicit, undefined, undefined, contentMode).surfaces).toEqual({});

      const active = cli(implicit, true)!;
      const permissive = cli(parseConstitution(constitutionDict([], "permissive")))!;
      const strict = cli(parseConstitution(constitutionDict([], "strict")))!;
      expect(active).toEqual(permissive);
      expect(strict.mode).toBe("strict");
      expect(active).not.toEqual(strict);
      // Same reason / aggregation treatment as the declared block: redacted
      // drops suppression_reasons and adds no aggregate for nothing suppressed.
      expect(active).toEqual(contentMode === "redacted"
        ? { patterns_delivered: [], patterns_suppressed: [], mode: "permissive" }
        : { patterns_delivered: [], patterns_suppressed: [], suppression_reasons: {}, mode: "permissive" });
      expect(Object.keys(active).sort()).toEqual(Object.keys(permissive).sort());

      // A declared block is unaffected by the activation signal.
      for (const declared of ["strict", "permissive"]) {
        const cons = parseConstitution(constitutionDict([], declared));
        expect(cli(cons, true)).toEqual(cli(cons));
      }
      // The signal never adds a surface the caller filtered out.
      expect(generateManifest(implicit, undefined, ["http"], contentMode, { cliInterceptorActive: true }).surfaces)
        .toEqual({});

      const receipt = manifestReceipt(active as unknown as Record<string, unknown>);
      if (contentMode !== undefined) receipt.content_mode = contentMode;
      expect(verifySessionManifestReceipt(receipt).filter((c) => c.status === "FAIL")).toEqual([]);
    });

    it(`${label}: patchChildProcess stores a signed, strictly valid manifest`, async () => {
      const constitutionPath = path.join(tempDir, "no-cli.yaml");
      fs.writeFileSync(constitutionPath, NO_CLI_YAML);
      const original = fs.readFileSync(constitutionPath);
      const pair = generateKeyPairSync("ed25519");
      const signingKey = Buffer.from(pair.privateKey.export({ type: "pkcs8", format: "pem" }) as string);
      const sink = new TestSink();
      await patchChildProcess({ constitutionPath, sink, agentId: "test-agent", contentMode, signingKey });
      SYNC_ENTRY_POINTS.execFileSync([ARG_TOKEN]);

      const [manifest] = sink.of("session_manifest");
      expect(manifest.status).toBe("PASS");
      expect(manifest.enforcement_surface).toBe("cli_interceptor");
      const surfaces = (manifest.extensions as Record<string, any>)["com.sanna.manifest"].surfaces;
      const declaredPermissive = generateManifest(
        parseConstitution(constitutionDict([], "permissive")), undefined, ["cli"], contentMode,
      ).surfaces.cli;
      expect(surfaces).toEqual({ cli: declaredPermissive });
      expect(verifySessionManifestReceipt(manifest).filter((c) => c.status === "FAIL")).toEqual([]);
      // Independent receipt signer; the loaded policy is still the reference.
      expect(verifyReceipt(manifest, pair.publicKey).errors).toEqual([]);
      expect(verifyReceipt(manifest, generateKeyPairSync("ed25519").publicKey).valid).toBe(false);
      expect((manifest.constitution_ref as Record<string, unknown>).policy_hash).toMatch(/^[0-9a-f]{64}$/);

      expect(sink.of("cli_invocation_allowed")).toHaveLength(1);
      expect(sink.of("cli_invocation_anomaly")).toHaveLength(0);
      expect(fs.readFileSync(constitutionPath).equals(original)).toBe(true);
    });
  }
});
