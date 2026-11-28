/**
 * Evidence handling shared by the CLI and HTTP interceptors (internal).
 *
 * Signing: a configured signingKey is validated once at startup and an
 * unusable key rejects startup in every mode. Without a signingKey receipts
 * are emitted unsigned (the established optional-key mode).
 *
 * Persistence relies on sink acknowledgement (store() resolving
 * {success: true}). The startup session_manifest is awaited: in enforce
 * mode an unacknowledged manifest refuses startup before anything is
 * patched; in audit / passthrough it is reported and anomaly tracking stays
 * off. Ordinary receipts are handed to sink.store synchronously and are
 * best-effort: a failure never changes the call's outcome and is reported
 * with a generic stage message (sink error text is not logged).
 */

import { createPrivateKey, randomUUID } from "node:crypto";
import type { KeyObject } from "node:crypto";

import type { Constitution, ContentMode, Receipt, ReceiptSink, SinkResult } from "../types.js";
import { assertEd25519Key } from "../crypto.js";
import { generateReceipt, signReceipt } from "../receipt.js";
import type { ReceiptParams } from "../receipt.js";
import { generateManifest } from "../manifest.js";
import { buildReceiptConstitutionRef } from "../approval.js";
import { computeConstitutionHash } from "../constitution.js";
import { hashContent } from "../hashing.js";
import { makeRedactionMarker, stringifyPythonEquivalent } from "../redaction.js";
import type { RedactionConfig } from "../redaction.js";

type InterceptorContentMode = "full" | "redacted" | "hashes_only";
export type ReceiptSigning = { key: KeyObject; signedBy: string } | null;

/** Fingerprint-bound namespace carrying the hashes_only omission declaration. */
const INTERCEPTOR_EXTENSION = "com.sanna.interceptor";

function isEnforcing(mode: string | undefined): boolean {
  return mode === undefined || mode === "enforce";
}

/** Validate contentMode and the configured signing key once, at startup. */
export function prepareStartup(
  contentMode: unknown,
  signingKey: Buffer | undefined,
  signedBy: string,
  label: string,
): ReceiptSigning {
  if (contentMode != null && contentMode !== "full" && contentMode !== "redacted" && contentMode !== "hashes_only") {
    throw new Error(`${label}: unknown contentMode ${JSON.stringify(contentMode)}`);
  }
  if (signingKey == null) return null;
  try {
    const key = createPrivateKey({ key: signingKey, format: "pem" });
    assertEd25519Key(key, "private", "Interceptor receipt signing key");
    return { key, signedBy };
  } catch {
    throw new Error(`${label}: configured signingKey is not a usable Ed25519 private key; refusing to start`);
  }
}

/**
 * Sign (when configured) and hand the receipt to sink.store synchronously.
 * Resolves to null when the sink acknowledged it, else to the failing stage.
 */
function signAndStore(sink: ReceiptSink, receipt: Record<string, unknown>, signing: ReceiptSigning): Promise<string | null> {
  let final = receipt;
  if (signing) {
    try {
      final = signReceipt(receipt, signing.key, signing.signedBy);
    } catch {
      return Promise.resolve("signing failed");
    }
  }
  let pending: unknown;
  try {
    pending = sink.store(final as unknown as Receipt);
  } catch {
    return Promise.resolve("rejected by the sink");
  }
  return Promise.resolve(pending).then(
    (result) => ((result as SinkResult | undefined)?.success === true ? null : "not acknowledged by the sink"),
    () => "rejected by the sink",
  );
}

/** Persist an ordinary call / anomaly receipt. Never throws or rejects. */
export async function persistReceipt(
  sink: ReceiptSink,
  receipt: Record<string, unknown>,
  signing: ReceiptSigning,
  label: string,
): Promise<void> {
  const failure = await signAndStore(sink, receipt, signing);
  if (failure) console.error(`${label}: receipt ${failure}`);
}

// ── Session manifest ─────────────────────────────────────────────────

/**
 * Generate, sign and persist the surface's session_manifest. Returns its
 * full_fingerprint only when it was generated and acknowledged (the anchor
 * for anomaly tracking). Enforce mode throws on any failure; audit /
 * passthrough keep the FAIL placeholder for a generation failure and report
 * an unacknowledged store.
 */
export async function emitSessionManifest(params: {
  constitution: Constitution;
  surface: "cli_interceptor" | "http_interceptor";
  sink: ReceiptSink;
  signing: ReceiptSigning;
  mode: string | undefined;
  contentMode: InterceptorContentMode | undefined;
  agentSessionId?: string;
  label: string;
}): Promise<string | null> {
  const { constitution, surface, contentMode, label } = params;
  const enforcing = isEnforcing(params.mode);
  const short = surface === "cli_interceptor" ? "cli" : "http";

  let manifestExt: Record<string, unknown>;
  let generated = true;
  try {
    // Only the active CLI interceptor describes an undeclared cli_permissions
    // block as its effective permissive default; HTTP is unchanged.
    manifestExt = generateManifest(constitution, undefined, [short], contentMode, {
      cliInterceptorActive: surface === "cli_interceptor",
    }) as unknown as Record<string, unknown>;
  } catch (err) {
    if (enforcing) {
      throw new Error(
        `${label}: session_manifest generation failed in enforce mode; refusing to start. ` +
          `Cause: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    generated = false;
    manifestExt = { version: "0.1", composition_basis: "static", surfaces: {} };
  }

  const receipt = generateReceipt({
    correlation_id: `manifest-${short}-${randomUUID().replace(/-/g, "").slice(0, 12)}`,
    inputs: { query: "session_manifest" },
    outputs: { response: "" },
    checks: [],
    status: generated ? "PASS" : "FAIL",
    constitution_ref: policyReference(constitution),
    enforcementSurface: surface,
    invariantsScope: "none",
    event_type: "session_manifest",
    extensions: { "com.sanna.manifest": manifestExt },
    content_mode: contentMode ?? null,
    content_mode_source: contentMode ? "local_config" : null,
    ...(params.agentSessionId ? { agent_identity: { agent_session_id: params.agentSessionId } } : {}),
  }) as unknown as Record<string, unknown>;

  const failure = await signAndStore(params.sink, receipt, params.signing);
  if (failure) {
    if (enforcing) throw new Error(`${label}: session_manifest ${failure} in enforce mode; refusing to start`);
    console.warn(`${label}: session_manifest ${failure} in ${params.mode} mode; continuing without anomaly tracking`);
    return null;
  }
  return generated ? (receipt.full_fingerprint as string) : null;
}

/**
 * constitution_ref naming the loaded policy. The interceptor holds no
 * trusted author key, so the author signature is never checked here:
 * signature_verified is null (signed, unchecked) or "no_signature". A
 * missing stored policy_hash is filled with the loaded policy's core hash.
 */
function policyReference(constitution: Constitution): Record<string, unknown> {
  const ref = buildReceiptConstitutionRef(constitution, null);
  if (typeof ref.policy_hash !== "string" || ref.policy_hash === "") {
    ref.policy_hash = computeConstitutionHash(constitution);
  }
  return ref;
}

// ── Ordinary call receipts ───────────────────────────────────────────

interface InterceptorCall {
  /** Retained call subject: {binary} or {method}. */
  subject: Record<string, unknown>;
  /** Call arguments (argv or url) and their key in full-content receipts. */
  argsKey: "argv" | "url";
  args: unknown;
  outputs: Record<string, unknown>;
  /** Value quoted in the authority reason, and whether it is the arguments. */
  quoted: string;
  quotedIsArgs: boolean;
}

/** Exact spec 2.14 omission declaration (fresh object per receipt). */
function contentOmission(): Record<string, unknown> {
  return {
    content_mode: "hashes_only",
    omitted_paths: ["inputs", "outputs"],
    retained_digests: ["context_hash", "output_hash"],
    independently_rehashable: false,
  };
}

function markerFor(value: unknown) {
  return makeRedactionMarker(typeof value === "string" ? value : stringifyPythonEquivalent(value));
}

/**
 * Build an unsigned ordinary call receipt whose content_mode matches what it
 * carries:
 * - hashes_only: digests and fingerprints are computed over the original
 *   evidence, the exact omission declaration is placed (fingerprint-bound)
 *   in extensions["com.sanna.interceptor"], then inputs/outputs are emptied.
 * - arguments redaction (contentMode "redacted", or redactionConfig
 *   selecting "arguments"): the arguments become one spec 2.11.1 marker at
 *   inputs.args. Interceptors store no result text, so "result_text"
 *   selects nothing. Labelled "redacted" only when a marker was applied.
 * - otherwise full content.
 */
export function buildCallReceipt(
  opts: {
    agentId: string;
    contentMode?: InterceptorContentMode;
    redactionConfig?: RedactionConfig;
    workflowId?: string;
    parentFingerprint?: string;
  },
  call: InterceptorCall,
  params: Omit<ReceiptParams, "inputs" | "outputs"> & { enforcement: Record<string, unknown> },
): Record<string, unknown> {
  const hashesOnly = opts.contentMode === "hashes_only";
  const fields: ReadonlyArray<string> = opts.redactionConfig?.enabled
    ? opts.redactionConfig.fields ?? ["arguments", "result_text"]
    : opts.contentMode === "redacted" ? ["arguments"] : [];
  const markArgs = !hashesOnly && (opts.contentMode === "redacted" || fields.includes("arguments"));
  const contentMode: ContentMode = hashesOnly ? "hashes_only" : markArgs ? "redacted" : opts.contentMode ? "full" : null;

  const inputs = markArgs
    ? { ...call.subject, args: markerFor(call.args), agent_id: opts.agentId }
    : { ...call.subject, [call.argsKey]: call.args, agent_id: opts.agentId };
  const hidden = hashesOnly || (markArgs && call.quotedIsArgs);
  const reason = String(params.enforcement.reason ?? "");
  const treatedReason = hidden && call.quoted
    ? reason.split(`'${call.quoted}'`).join(`'${hashesOnly ? hashContent(call.quoted) : "<redacted>"}'`)
    : reason;

  const receipt = generateReceipt({
    ...params,
    inputs,
    outputs: { ...call.outputs },
    enforcement: { ...params.enforcement, reason: treatedReason },
    content_mode: contentMode,
    content_mode_source: contentMode ? "local_config" : null,
    workflow_id: opts.workflowId ?? null,
    parent_receipts: opts.parentFingerprint ? [opts.parentFingerprint] : null,
    ...(hashesOnly ? { extensions: { [INTERCEPTOR_EXTENSION]: { content_omission: contentOmission() } } } : {}),
  }) as unknown as Record<string, unknown>;

  if (hashesOnly) {
    receipt.inputs = {};
    receipt.outputs = {};
  } else if (markArgs) {
    receipt.redacted_fields = ["inputs.args"];
  }
  return receipt;
}
