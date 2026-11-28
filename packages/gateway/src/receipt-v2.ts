/**
 * Sanna Gateway — Receipt v2.0 Triad
 *
 * Enhanced receipt generation with three deterministic hashes, embedded at
 * extensions["com.sanna.gateway"].receipt_triad (SAN-848):
 * - input_hash:     hash of the incoming request {tool, args} (spec §7.2)
 * - reasoning_hash: SHA-256 of the raw UTF-8 `_justification` (spec §7.2)
 * - action_hash:    at the gateway boundary this equals input_hash — the
 *                    gateway can only observe the tool call it proxied, not
 *                    what the downstream server actually executed.
 *                    context_limitation documents this constraint for
 *                    downstream verifiers. Mirrors Python's
 *                    sanna.gateway.receipt_v2.compute_receipt_triad.
 */

import { hashBytes, hashReceiptObj } from "@sanna-ai/core";
import type { AuthorityDecision, CheckResult } from "@sanna-ai/core";

// ── Types ────────────────────────────────────────────────────────────

export interface ReceiptTriad {
  input_hash: string;
  reasoning_hash: string;
  action_hash: string;
  context_limitation: string;
}

// ── Hash computation ─────────────────────────────────────────────────

/**
 * Hash of the incoming request (spec §7.2):
 * SHA-256 of canonical `{"tool": toolName, "args": args}` with the
 * `_justification` argument removed -- the same object the gateway records
 * at `inputs.tool` / `inputs.args`, so verifiers can recompute it. Mirrors
 * Python's compute_receipt_triad. (Earlier releases hashed
 * `{tool_name, arguments}`; verifiers still recognise that historical shape.)
 *
 * Receipt evidence over caller-supplied argument names, so it uses the
 * receipt canonical encoding (spec §3.1 UTF-8 key order, Python
 * `sort_keys=True`) rather than `hashObj`'s UTF-16 order.
 */
export function computeInputHash(
  toolName: string,
  args: Record<string, unknown>,
): string {
  const argsClean = Object.fromEntries(
    Object.entries(args).filter(([k]) => k !== "_justification"),
  );
  return hashReceiptObj({ tool: toolName, args: argsClean });
}

/**
 * Receipt triad `reasoning_hash` (spec §7.2): SHA-256 over the literal
 * UTF-8 bytes of the extracted `_justification` string, or over the empty
 * bytes when absent. Bare 64 lower-hex. No canonical JSON, Unicode
 * normalization, trimming or line-ending transformation is applied (unlike
 * `hashContent`). Mirrors Python's sanna.gateway.receipt_v2
 * compute_receipt_triad.
 */
export function computeJustificationHash(justification?: string): string {
  return hashBytes(Buffer.from(justification ?? "", "utf-8"));
}

/**
 * Receipt triad `reasoning_hash` (spec §7.2).
 *
 * The call shape is kept for source compatibility; the result depends only
 * on `justification` and equals `computeJustificationHash(justification)`.
 * The authority decision and check results do not contribute -- the signed
 * receipt's checks are covered by its fingerprints, not by this hash.
 */
export function computeReasoningHash(
  _authorityDecision: AuthorityDecision,
  _checkResults: CheckResult[],
  justification?: string,
): string {
  return computeJustificationHash(justification);
}

/**
 * Build the complete receipt triad from pre-computed hashes.
 *
 * At the gateway boundary, action_hash always equals input_hash: the
 * gateway is a proxy and cannot attest to what the downstream server
 * actually executed, only to the tool call it observed and forwarded.
 * context_limitation is fixed to "gateway_boundary" to document this for
 * downstream verifiers (SAN-848; mirrors Python's
 * sanna.gateway.receipt_v2.compute_receipt_triad).
 */
export function buildReceiptTriad(
  inputHash: string,
  reasoningHash: string,
): ReceiptTriad {
  return {
    input_hash: inputHash,
    reasoning_hash: reasoningHash,
    action_hash: inputHash,
    context_limitation: "gateway_boundary",
  };
}
