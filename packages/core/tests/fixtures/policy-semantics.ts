import { resolve } from "node:path";
import type { Constitution } from "../../src/types.js";

/** Authored policy shared by core and CLI save/sign round-trip tests. */
export const POLICY_PRESERVATION_YAML = resolve(__dirname, "policy-preservation.yaml");

function dropNullish(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(dropNullish);
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      if (v !== null && v !== undefined) out[k] = dropNullish(v);
    }
    return out;
  }
  return value;
}

/**
 * Policy semantics: everything except the signature block and policy_hash.
 * Null and absent optional fields are equivalent (e.g. must_escalate.target.handler
 * is persisted as explicit null per SAN-490); canonical-byte checks cover exactness.
 */
export function policySemantics(c: Constitution): unknown {
  const clone = structuredClone(c);
  clone.policy_hash = null;
  clone.provenance = { ...clone.provenance, signature: null };
  return dropNullish(clone);
}
