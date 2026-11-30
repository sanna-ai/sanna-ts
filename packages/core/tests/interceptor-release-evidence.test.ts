/**
 * Release evidence for the ordinary CLI and HTTP interceptor paths,
 * parameterized over both surfaces: persisted signed full / hashes_only
 * receipts and the startup session_manifest verified with the public
 * verifier, selective arguments redaction, signing-key and sink
 * acknowledgement startup contract. Hermetic: /bin/echo with inert data,
 * and a mocked original fetch behind the real patched fetch.
 */

import { describe, it, expect, afterEach, beforeEach, beforeAll, afterAll, vi } from "vitest";
import type { MockInstance } from "vitest";
import { createRequire } from "node:module";
import { generateKeyPairSync } from "node:crypto";
import type { KeyObject } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

const manifestFault = vi.hoisted(() => ({ fail: false }));
vi.mock("../src/manifest.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/manifest.js")>();
  return {
    ...actual,
    generateManifest: (...args: Parameters<typeof actual.generateManifest>) => {
      if (manifestFault.fail) throw new Error("test-induced manifest generation failure");
      return actual.generateManifest(...args);
    },
  };
});
// No DNS lookups from the SSRF guard: empty answers == NXDOMAIN.
vi.mock("node:dns/promises", () => ({
  resolve4: vi.fn().mockResolvedValue([]),
  resolve6: vi.fn().mockResolvedValue([]),
}));

import { patchChildProcess, unpatchChildProcess } from "../src/interceptors/child-process-interceptor.js";
import type { PatchOptions } from "../src/interceptors/child-process-interceptor.js";
import { patchFetch, unpatchFetch } from "../src/interceptors/fetch-interceptor.js";
import type { HttpPatchOptions } from "../src/interceptors/fetch-interceptor.js";
import { verifyReceipt } from "../src/verifier.js";
import { hashReceiptObj } from "../src/hashing.js";
import { computeConstitutionHash, loadConstitution } from "../src/constitution.js";
import { makeRedactionMarker, stringifyPythonEquivalent } from "../src/redaction.js";
import type { Receipt, ReceiptSink, SinkResult } from "../src/types.js";

type R = Record<string, unknown>;

const require_ = createRequire(import.meta.url);
const MARKER = "sanna-inert-q7v3k9";
const AGENT = "release-test-agent";
const SINK_DETAIL = "test sink detail";
const HOST = "https://service.sanna-test.invalid";
const ALLOWED_URL = `${HOST}/items?probe=${MARKER}`;
const OMISSION = {
  content_mode: "hashes_only",
  omitted_paths: ["inputs", "outputs"],
  retained_digests: ["context_hash", "output_hash"],
  independently_rehashable: false,
};
const HTTP_YAML = `
sanna_constitution: "0.1.0"
identity: { agent_name: release-test, domain: testing, description: Release evidence tests }
provenance: { authored_by: test-author, approved_by: [test-approver], approval_date: "2026-01-01", approval_method: manual }
boundaries:
  - { id: B001, description: test, category: safety, severity: critical }
api_permissions:
  mode: strict
  justification_required: false
  endpoints:
    - { id: API011, url_pattern: "${HOST}/*", authority: can_execute, methods: ["GET"], description: Local test service }
  invariants: []
`;

let tmpDir: string;
let httpConstitution: string;
let signingKeyPem: Buffer;
let trustedKey: KeyObject;
let otherKey: KeyObject;
let ecKeyPem: Buffer;

beforeAll(() => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sanna-release-evidence-"));
  httpConstitution = path.join(tmpDir, "http.yaml");
  fs.writeFileSync(httpConstitution, HTTP_YAML);
  const pair = generateKeyPairSync("ed25519");
  signingKeyPem = Buffer.from(pair.privateKey.export({ type: "pkcs8", format: "pem" }) as string);
  trustedKey = pair.publicKey;
  otherKey = generateKeyPairSync("ed25519").publicKey;
  const ec = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
  ecKeyPem = Buffer.from(ec.export({ type: "pkcs8", format: "pem" }) as string);
});
afterAll(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

/** Records the exact serialized bytes it acknowledges; per-call outcome. */
class RecordingSink implements ReceiptSink {
  bytes: string[] = [];
  calls = 0;
  constructor(private readonly outcome: (n: number) => "ok" | "reject" | "fail" | "throw" = () => "ok") {}
  store(receipt: Receipt): Promise<SinkResult> {
    const outcome = this.outcome(this.calls++);
    if (outcome === "throw") throw new Error(SINK_DETAIL);
    if (outcome === "reject") return Promise.reject(new Error(SINK_DETAIL));
    if (outcome === "fail") return Promise.resolve({ success: false, error: SINK_DETAIL });
    this.bytes.push(JSON.stringify(receipt));
    return Promise.resolve({ success: true });
  }
  find(eventType: string): R {
    return this.bytes.map((b) => JSON.parse(b) as R).find((r) => r.event_type === eventType)!;
  }
}

interface Surface {
  name: "cli_interceptor" | "http_interceptor";
  event: string;
  constitution: () => string;
  patch: (options: R) => Promise<void>;
  unpatch: () => void;
  /** The entry point the interceptor replaces (leak detection). */
  entry: () => unknown;
  call: () => Promise<void>;
  inputs: R;
  outputs: R;
  argsKey: string;
  args: unknown;
}

const SURFACES: Surface[] = [
  {
    name: "cli_interceptor",
    event: "cli_invocation_allowed",
    constitution: () => path.resolve(import.meta.dirname, "fixtures", "cli-permissive.yaml"),
    patch: (o) => patchChildProcess(o as unknown as PatchOptions),
    unpatch: unpatchChildProcess,
    entry: () => require_("node:child_process").execFile,
    call: () => new Promise<void>((resolve, reject) => {
      require_("node:child_process").execFile("/bin/echo", [MARKER], (err: Error | null, out: string) => {
        if (err) return reject(err);
        expect(out.trim()).toBe(MARKER);
        resolve();
      });
    }),
    inputs: { binary: "echo", argv: [MARKER], agent_id: AGENT },
    outputs: { exit_code: 0 },
    argsKey: "argv",
    args: [MARKER],
  },
  {
    name: "http_interceptor",
    event: "api_invocation_allowed",
    constitution: () => httpConstitution,
    patch: (o) => patchFetch(o as unknown as HttpPatchOptions),
    unpatch: unpatchFetch,
    entry: () => globalThis.fetch,
    call: async () => {
      expect(await (await fetch(ALLOWED_URL)).text()).toBe("local-ok");
    },
    inputs: { method: "GET", url: ALLOWED_URL, agent_id: AGENT },
    outputs: { status_code: 200 },
    argsKey: "url",
    args: ALLOWED_URL,
  },
];

function expectVerified(receipt: R) {
  const result = verifyReceipt(receipt, trustedKey);
  expect(result.errors).toEqual([]);
  expect(result.checks_performed).toContain("signature");
  expect(verifyReceipt(receipt, otherKey).valid).toBe(false);
  return result;
}

const logged = (spy: MockInstance) => spy.mock.calls.map((a) => a.map(String).join(" ")).join("\n");

let realFetch: typeof globalThis.fetch;
let warnSpy: MockInstance;
let errorSpy: MockInstance;

beforeEach(() => {
  realFetch = globalThis.fetch;
  // Mocked transport: the patched fetch wraps this as its original.
  globalThis.fetch = vi.fn(async () =>
    new Response("local-ok", { status: 200, headers: { "content-type": "text/plain" } })) as unknown as typeof fetch;
  warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
  errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(() => {
  unpatchChildProcess();
  unpatchFetch();
  globalThis.fetch = realFetch;
  manifestFault.fail = false;
  warnSpy.mockRestore();
  errorSpy.mockRestore();
});

describe.each(SURFACES)("$name", (s) => {
  const start = (sink: ReceiptSink, extra: R = {}) =>
    s.patch({ constitutionPath: s.constitution(), sink, agentId: AGENT, ...extra });

  it.each(["full", "hashes_only"] as const)("%s: persisted signed call and manifest verify under the matching key", async (contentMode) => {
    const sink = new RecordingSink();
    await start(sink, { contentMode, signingKey: signingKeyPem });
    await s.call();

    const manifest = sink.find("session_manifest");
    expectVerified(manifest);
    const constitution = loadConstitution(s.constitution());
    expect(manifest.constitution_ref).toMatchObject({
      policy_hash: computeConstitutionHash(constitution),
      signature_verified: "no_signature",
    });

    const r = sink.find(s.event);
    const result = expectVerified(r);
    expect(r.content_mode).toBe(contentMode);
    // Digests are of the original evidence in both modes.
    expect(r.context_hash).toBe(hashReceiptObj(s.inputs));
    expect(r.output_hash).toBe(hashReceiptObj(s.outputs));
    if (contentMode === "full") {
      expect([r.inputs, r.outputs, r.extensions]).toEqual([s.inputs, s.outputs, undefined]);
      expect(result.warnings.join("\n")).not.toMatch(/HASHES_ONLY/);
    } else {
      expect([r.inputs, r.outputs]).toEqual([{}, {}]);
      expect(r.extensions).toEqual({ "com.sanna.interceptor": { content_omission: OMISSION } });
      expect(result.warnings.join("\n")).toMatch(/HASHES_ONLY_OMISSION_DECLARED.*rehash skipped.*verified receipt signature/);
      expect(sink.bytes.join("\n")).not.toContain(MARKER);
    }
  });

  it("unsigned hashes_only verifies without a key; malformed or misplaced declarations are rejected", async () => {
    const sink = new RecordingSink();
    await start(sink, { contentMode: "hashes_only" });
    await s.call();
    const r = sink.find(s.event);
    expect(r.receipt_signature).toBeUndefined();
    expect(verifyReceipt(r).errors).toEqual([]);

    const malformed = structuredClone(r);
    ((malformed.extensions as R)["com.sanna.interceptor"] as R).content_omission = { ...OMISSION, independently_rehashable: true };
    expect(verifyReceipt(malformed).errors.join("\n")).toMatch(/HASHES_ONLY_OMISSION_DECLARATION_MALFORMED/);

    const otherSurface = { ...structuredClone(r), enforcement_surface: s.name === "cli_interceptor" ? "http_interceptor" : "cli_interceptor" };
    expect(verifyReceipt(otherSurface).errors.join("\n")).toMatch(/HASHES_ONLY_OMISSION_DECLARATION_MISMATCH/);
  });

  it("selective arguments redaction marks the stored arguments; result_text alone marks nothing", async () => {
    const marked = new RecordingSink();
    await start(marked, { signingKey: signingKeyPem, redactionConfig: { enabled: true, fields: ["arguments"] } });
    await s.call();
    const r = marked.find(s.event);
    const retained = Object.fromEntries(Object.entries(s.inputs).filter(([k]) => k !== s.argsKey));
    const original = typeof s.args === "string" ? s.args : stringifyPythonEquivalent(s.args);
    expect(r.inputs).toEqual({ ...retained, args: makeRedactionMarker(original) });
    expect([r.content_mode, r.redacted_fields]).toEqual(["redacted", ["inputs.args"]]);
    expect(marked.bytes.join("\n")).not.toContain(MARKER);
    expectVerified(r);
    s.unpatch();

    const resultOnly = new RecordingSink();
    await start(resultOnly, { redactionConfig: { enabled: true, fields: ["result_text"] } });
    await s.call();
    const plain = resultOnly.find(s.event);
    expect([plain.inputs, plain.content_mode, plain.redacted_fields]).toEqual([s.inputs, undefined, undefined]);
    expect(verifyReceipt(plain).errors).toEqual([]);
    s.unpatch();

    const combined = new RecordingSink();
    await start(combined, {
      contentMode: "redacted", signingKey: signingKeyPem,
      redactionConfig: { enabled: true, fields: ["result_text"] },
    });
    await s.call();
    const c = combined.find(s.event);
    expect(c.inputs).toEqual({ ...retained, args: makeRedactionMarker(original) });
    expect([c.content_mode, c.redacted_fields]).toEqual(["redacted", ["inputs.args"]]);
    expect(combined.bytes.join("\n")).not.toContain(MARKER);
    expectVerified(c);
  });

  it.each([
    ["garbage", "enforce"], ["garbage", "audit"], ["non-Ed25519", undefined], ["non-Ed25519", "passthrough"],
  ] as const)("rejects a %s signing key in %s mode with nothing patched", async (kind, mode) => {
    const before = s.entry();
    const sink = new RecordingSink();
    const signingKey = kind === "garbage" ? Buffer.from("not a PEM key") : ecKeyPem;
    await expect(start(sink, { mode, signingKey })).rejects.toThrow(/not a usable Ed25519 private key; refusing to start/);
    expect(sink.calls).toBe(0);
    expect(s.entry()).toBe(before);

    await start(sink, { signingKey: signingKeyPem }); // state left clean
    expect(s.entry()).not.toBe(before);
  });

  it.each([true, false])("enforce: installs only after the sink acknowledges the manifest (acknowledged=%s)", async (ack) => {
    const before = s.entry();
    const gate: { release?: (r: SinkResult) => void } = {};
    const sink: ReceiptSink = { store: () => new Promise<SinkResult>((resolve) => { gate.release = resolve; }) };
    const starting = start(sink, { signingKey: signingKeyPem });
    await vi.waitFor(() => expect(gate.release).toBeDefined());
    expect(s.entry()).toBe(before);

    gate.release!(ack ? { success: true } : { success: false, error: SINK_DETAIL });
    if (ack) {
      await starting;
      expect(s.entry()).not.toBe(before);
    } else {
      await expect(starting).rejects.toThrow(/not acknowledged by the sink in enforce mode; refusing to start/);
      expect(s.entry()).toBe(before);
    }
  });

  it.each(["reject", "fail", "throw"] as const)("enforce refuses to start when the manifest store does %s", async (outcome) => {
    const before = s.entry();
    const err = await start(new RecordingSink(() => outcome)).then(() => null, (e: Error) => e);
    expect(err?.message).toMatch(/(rejected|not acknowledged) by the sink in enforce mode; refusing to start/);
    expect(err?.message).not.toContain(SINK_DETAIL);
    expect(s.entry()).toBe(before);
  });

  it("enforce: manifest generation failure persists no manifest and patches nothing", async () => {
    manifestFault.fail = true;
    const before = s.entry();
    const sink = new RecordingSink();
    await expect(start(sink)).rejects.toThrow(/generation failed in enforce mode; refusing to start/);
    expect(sink.calls).toBe(0);
    expect(s.entry()).toBe(before);
  });

  it("audit continues past an unacknowledged manifest; call-time sink failures are reported generically", async () => {
    const sink = new RecordingSink(() => "reject");
    await start(sink, { mode: "audit", signingKey: signingKeyPem });
    expect(logged(warnSpy)).toMatch(/session_manifest rejected by the sink in audit mode/);

    await s.call(); // outcome unchanged by the failing store
    await vi.waitFor(() => expect(logged(errorSpy)).toMatch(/receipt rejected by the sink/));
    const output = logged(warnSpy) + logged(errorSpy);
    expect(output).not.toContain(SINK_DETAIL);
    expect(output).not.toContain(MARKER);
  });
});
