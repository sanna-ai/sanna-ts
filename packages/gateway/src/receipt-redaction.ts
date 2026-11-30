/**
 * Sanna Gateway — call-receipt content privacy (spec sections 2.11, 2.14).
 *
 * The gateway emits tool-call content at `inputs.args` and `outputs.content`
 * (not the library-mode `inputs.context` / `outputs.response` fields that
 * @sanna-ai/core's applyRedaction targets). This module applies the resolved
 * CallReceiptPrivacy (see resolveCallReceiptPrivacy in config.ts) to the
 * fields the gateway ACTUALLY emits, before the receipt is hashed,
 * fingerprinted, signed, persisted or exported.
 *
 * markers (content_mode "redacted", or redaction.enabled):
 *
 *   redaction.fields entry   receipt path        value replaced
 *   ----------------------   -----------------   ---------------------------
 *   "arguments"              inputs.args         tool-call arguments object
 *   "result_text"            outputs.content     downstream MCP content array
 *
 *   Every selected field is replaced wholesale by a spec 2.11.1 marker --
 *   including a null result on halt/escalate paths -- so a "redacted" label
 *   always has a marker behind every selected path. original_hash recipe
 *   (for auditors recomputing provenance from the original value):
 *
 *     s = value                                    if value is a string
 *     s = json.dumps(value, sort_keys=True)        otherwise (Python-default
 *         separators ", " / ": ", ensure_ascii=True; stringifyPythonEquivalent;
 *         null -> "null"; keys in code-point order, so U+E123 sorts before
 *         U+10400; numbers in Python int / float.__repr__ notation per the
 *         JSON wire round trip -- see stringifyPythonEquivalent for the JS
 *         numeric limits)
 *     original_hash = sha256(NFC(s).encode("utf-8")).hexdigest()
 *
 *   For structured values ensure_ascii makes s pure ASCII, so the NFC step
 *   is a no-op there: NFD and NFC spellings inside an object hash
 *   differently (as in Python); only bare string values are NFC-merged.
 *
 *   Serializing non-string values (rather than trusting their shape) also
 *   satisfies the spec 2.11.4 injection guard: agent-supplied marker-shaped
 *   arguments are re-redacted, never passed through.
 *
 * hashes_only (content_mode "hashes_only"):
 *
 *   context_hash / output_hash are computed over the ORIGINAL
 *   {tool, args} / {content} objects (honest digests, covered by the
 *   fingerprint and signature); the caller then empties `inputs` and
 *   `outputs` (the schema requires both containers) and records a signed
 *   `content_omission` declaration under extensions["com.sanna.gateway"].
 *
 * raw: detached copies of the original values (no other change).
 *
 * The caller's objects are never mutated: the live arguments are still
 * forwarded downstream / to escalation, and the live result is still
 * returned to the agent.
 */

import { makeRedactionMarker, stringifyPythonEquivalent } from "@sanna-ai/core";
import type { ContentMode } from "@sanna-ai/core";

import type { CallReceiptPrivacy } from "./config.js";

export const GATEWAY_REDACTION_PATHS = {
  arguments: "inputs.args",
  result_text: "outputs.content",
} as const;

/** Signed in-receipt diagnostic for hashes_only call receipts (fresh object per receipt). */
export function hashesOnlyContentOmission(): Record<string, unknown> {
  return {
    content_mode: "hashes_only",
    omitted_paths: ["inputs", "outputs"],
    retained_digests: ["context_hash", "output_hash"],
    independently_rehashable: false,
  };
}

export interface GatewayReceiptContent {
  /** Objects passed to generateReceipt (their digests become context_hash / output_hash). */
  inputs: Record<string, unknown>;
  outputs: Record<string, unknown>;
  /** Receipt paths that hold markers (spec 2.11.2), in stable order. */
  redactedFields: string[];
  /** hashes_only: caller must empty inputs/outputs after digesting. */
  stripAfterDigest: boolean;
  /** content_mode label describing the treatment actually applied. */
  contentMode: ContentMode;
}

function markerFor(value: unknown) {
  return makeRedactionMarker(
    typeof value === "string" ? value : stringifyPythonEquivalent(value),
  );
}

function detached<T>(value: T): T {
  return value === null || value === undefined ? value : structuredClone(value);
}

/**
 * Build the `inputs` / `outputs` objects for a gateway call receipt under the
 * resolved privacy policy. Returns detached copies.
 */
export function buildGatewayReceiptContent(
  toolName: string,
  args: Record<string, unknown>,
  content: unknown[] | null,
  privacy: CallReceiptPrivacy,
): GatewayReceiptContent {
  // Detached snapshots: the gateway later appends its _sanna_receipt summary
  // to the live result array it returns to the agent; the signed receipt must
  // not alias that array.
  const rawInputs = { tool: toolName, args: detached(args) };
  const rawOutputs = { content: detached(content ?? null) };

  if (privacy.kind === "hashes_only") {
    return {
      inputs: rawInputs,
      outputs: rawOutputs,
      redactedFields: [],
      stripAfterDigest: true,
      contentMode: "hashes_only",
    };
  }

  if (privacy.kind === "markers") {
    const redactedFields: string[] = [];
    const inputs: Record<string, unknown> = { ...rawInputs };
    const outputs: Record<string, unknown> = { ...rawOutputs };
    if (privacy.fields.includes("arguments")) {
      inputs.args = markerFor(args);
      redactedFields.push(GATEWAY_REDACTION_PATHS.arguments);
    }
    if (privacy.fields.includes("result_text")) {
      outputs.content = markerFor(content ?? null);
      redactedFields.push(GATEWAY_REDACTION_PATHS.result_text);
    }
    return {
      inputs,
      outputs,
      redactedFields,
      stripAfterDigest: false,
      contentMode: "redacted",
    };
  }

  return {
    inputs: rawInputs,
    outputs: rawOutputs,
    redactedFields: [],
    stripAfterDigest: false,
    contentMode: privacy.contentMode,
  };
}
