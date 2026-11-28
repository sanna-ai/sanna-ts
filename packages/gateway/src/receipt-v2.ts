/**
 * Sanna Gateway — Receipt v2.0 Triad
 *
 * Enhanced receipt generation with three deterministic hashes, embedded at
 * extensions["com.sanna.gateway"].receipt_triad (SAN-848):
 * - input_hash:     hash of the incoming request {tool, args} (spec §7.2)
 * - reasoning_hash: hash of governance reasoning (decision + checks)
 * - action_hash:    at the gateway boundary this equals input_hash — the
 *                    gateway can only observe the tool call it proxied, not
 *                    what the downstream server actually executed.
 *                    context_limitation documents this constraint for
 *                    downstream verifiers. Mirrors Python's
 *                    sanna.gateway.receipt_v2.compute_receipt_triad.
 */

import { hashObj, hashReceiptObj } from "@sanna-ai/core";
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
 * Hash of governance reasoning: authority decision, check results,
 * and optional justification.
 */
export function computeReasoningHash(
  authorityDecision: AuthorityDecision,
  checkResults: CheckResult[],
  justification?: string,
): string {
  return hashObj({
    decision: authorityDecision.decision,
    reason: authorityDecision.reason,
    boundary_type: authorityDecision.boundary_type,
    checks: checkResults.map((c) => ({
      check_id: c.check_id,
      passed: c.passed,
      severity: c.severity,
    })),
    justification: justification ?? null,
  });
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
