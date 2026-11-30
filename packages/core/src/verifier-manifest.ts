/**
 * SAN-358: Verifier assertions for session_manifest + invocation_anomaly receipts.
 *
 * Mirror of Python src/sanna/verify_manifest.py (sanna-repo PR #46).
 * Every Check.message string matches Python character-for-character.
 */

import { VALID_SUPPRESSION_REASONS, SUPPRESSION_REASON_UNKNOWN } from "./manifest.js";
import type { Check } from "./types.js";

const ANOMALY_CAPABILITY_FIELD: Record<string, string> = {
  invocation_anomaly: "attempted_tool",
  cli_invocation_anomaly: "attempted_command",
  api_invocation_anomaly: "attempted_endpoint",
};

// Documented inputs.query shapes for anomaly receipts: "<prefix><capability>".
// Emitters: gateway "tools/call name=", CLI "subprocess name=", HTTP
// "api endpoint=" (TypeScript) / "http endpoint=" (Python). Under content_mode
// redacted / hashes_only the capability part MUST carry the same treated value
// as the com.sanna.anomaly attempted_* field (spec 2.22.5). Mirrors Python
// verify_manifest._ANOMALY_QUERY_PREFIXES.
const ANOMALY_QUERY_PREFIXES: Record<string, readonly string[]> = {
  invocation_anomaly: ["tools/call name="],
  cli_invocation_anomaly: ["subprocess name="],
  api_invocation_anomaly: ["http endpoint=", "api endpoint="],
};

const ANOMALY_SURFACE_NAME: Record<string, string> = {
  invocation_anomaly: "mcp",
  cli_invocation_anomaly: "cli",
  api_invocation_anomaly: "http",
};

const VALID_MANIFEST_ENFORCEMENT_SURFACES = new Set([
  "gateway", "cli_interceptor", "http_interceptor", "mixed",
]);

export const VALID_ANOMALY_EVENT_TYPES = new Set([
  "invocation_anomaly", "cli_invocation_anomaly", "api_invocation_anomaly",
]);

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

const CROSS_RECEIPT_SKIP_MSG =
  "Cross-receipt parent resolution requires receipt set; use verify_receipt_set";

/** Checks that only verifyReceiptSet can resolve. Mirrors Python CROSS_RECEIPT_CHECK_NAMES. */
export const CROSS_RECEIPT_CHECK_NAMES: ReadonlySet<string> = new Set([
  "anomaly_parent_receipts_resolves_to_session_manifest",
  "anomaly_attempted_capability_in_parent_suppressed_or_absent",
]);

// -- Helper: Check 8 --

function checkConstitutionRef(receipt: Record<string, unknown>): Check[] {
  const constitutionRef = receipt.constitution_ref as Record<string, unknown> | undefined;
  if (constitutionRef && typeof constitutionRef === "object") {
    const policyHash = constitutionRef.policy_hash;
    if (policyHash && typeof policyHash === "string") {
      return [{
        name: "manifest_constitution_ref_present",
        status: "PASS",
        message: "constitution_ref.policy_hash present",
      }];
    }
  }
  return [{
    name: "manifest_constitution_ref_present",
    status: "FAIL",
    message: (
      "session_manifest receipt requires constitution_ref.policy_hash " +
      "(manifest is meaningless without constitution binding)"
    ),
  }];
}

// -- Helper: Check 9 --

function checkEnforcementSurface(
  receipt: Record<string, unknown>,
  surfaces: Record<string, unknown>,
): Check[] {
  const enforcementSurface = receipt.enforcement_surface as string | undefined;
  if (enforcementSurface === undefined || enforcementSurface === null) {
    return [];
  }

  if (!VALID_MANIFEST_ENFORCEMENT_SURFACES.has(enforcementSurface)) {
    return [{
      name: "manifest_enforcement_surface_consistent",
      status: "FAIL",
      message: (
        `session_manifest enforcement_surface '${enforcementSurface}' ` +
        "not in valid set {gateway, cli_interceptor, http_interceptor, mixed}"
      ),
    }];
  }

  const surfaceCount = typeof surfaces === "object" && surfaces !== null
    ? Object.keys(surfaces).length
    : 0;

  if (enforcementSurface === "mixed") {
    if (surfaceCount < 2) {
      return [{
        name: "manifest_enforcement_surface_consistent",
        status: "FAIL",
        message: (
          `session_manifest with enforcement_surface='mixed' requires ` +
          `surfaces dict with at least 2 entries; got ${surfaceCount}`
        ),
      }];
    }
  } else if (enforcementSurface === "gateway") {
    if (typeof surfaces === "object" && surfaces !== null && !("mcp" in surfaces)) {
      return [{
        name: "manifest_enforcement_surface_consistent",
        status: "FAIL",
        message: "session_manifest with enforcement_surface='gateway' missing 'mcp' surface",
      }];
    }
  } else if (enforcementSurface === "cli_interceptor") {
    if (typeof surfaces === "object" && surfaces !== null && !("cli" in surfaces)) {
      return [{
        name: "manifest_enforcement_surface_consistent",
        status: "FAIL",
        message: "session_manifest with enforcement_surface='cli_interceptor' missing 'cli' surface",
      }];
    }
  } else if (enforcementSurface === "http_interceptor") {
    if (typeof surfaces === "object" && surfaces !== null && !("http" in surfaces)) {
      return [{
        name: "manifest_enforcement_surface_consistent",
        status: "FAIL",
        message: "session_manifest with enforcement_surface='http_interceptor' missing 'http' surface",
      }];
    }
  }

  return [{
    name: "manifest_enforcement_surface_consistent",
    status: "PASS",
    message: `enforcement_surface='${enforcementSurface}' is consistent with surfaces`,
  }];
}

// -- Helper: SAN-406 redaction markers check --

function isValidRedactionMarker(value: unknown, contentMode: string): boolean {
  if (typeof value !== "string") return false;
  if (contentMode === "redacted") return value === "<redacted>";
  if (contentMode === "hashes_only") return SHA256_HEX_RE.test(value);
  return true;  // "full" / null / undefined: any value passes (defensive).
}

/**
 * Exact spec section 2.11.1 marker object: exactly `{__redacted__: true,
 * original_hash: "<64 lowercase hex>"}` (schema RedactionMarker is
 * additionalProperties:false). Extra keys or arrays are never markers.
 * Mirrors Python verify._is_redaction_marker. Internal (not re-exported).
 */
export function isExactRedactionMarker(value: unknown): boolean {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (keys.length !== 2 || !keys.includes("__redacted__") || !keys.includes("original_hash")) {
    return false;
  }
  if (obj.__redacted__ !== true) return false;
  const oh = obj.original_hash;
  return typeof oh === "string" && /^[a-f0-9]{64}$/.test(oh);
}

function isAnomalyQueryEvent(eventType: unknown): eventType is string {
  return (
    typeof eventType === "string" &&
    Object.prototype.hasOwnProperty.call(ANOMALY_QUERY_PREFIXES, eventType)
  );
}

/**
 * Does an anomaly receipt's `inputs.query` honour spec 2.22.5 name treatment?
 * Mirrors Python verify_manifest.anomaly_query_is_treated.
 *
 * Only constrains content_mode redacted / hashes_only anomaly receipts.
 * Accepted: absent / null / "" query; an exact 2.11.1 marker; or
 * `<documented prefix><treated>` where `<treated>` is valid for the mode and,
 * when the com.sanna.anomaly capability field is present, equals it.
 */
export function anomalyQueryIsTreated(receipt: Record<string, unknown>): boolean {
  const rawMode = receipt.content_mode;
  if (rawMode !== "redacted" && rawMode !== "hashes_only") return true;
  const contentMode: string = rawMode as string;
  const eventType = receipt.event_type;
  if (!isAnomalyQueryEvent(eventType)) return true;
  const prefixes = ANOMALY_QUERY_PREFIXES[eventType];
  const inputs = receipt.inputs;
  const query =
    typeof inputs === "object" && inputs !== null && !Array.isArray(inputs)
      ? (inputs as Record<string, unknown>).query
      : undefined;
  if (query === undefined || query === null || query === "") return true;
  if (isExactRedactionMarker(query)) return true;
  if (typeof query !== "string") return false;
  const extensions = receipt.extensions;
  const anomalyExt =
    typeof extensions === "object" && extensions !== null
      ? (extensions as Record<string, unknown>)["com.sanna.anomaly"]
      : undefined;
  const expected =
    typeof anomalyExt === "object" && anomalyExt !== null
      ? (anomalyExt as Record<string, unknown>)[ANOMALY_CAPABILITY_FIELD[eventType]]
      : undefined;
  for (const prefix of prefixes) {
    if (query.startsWith(prefix)) {
      const treated = query.slice(prefix.length);
      if (!isValidRedactionMarker(treated, contentMode)) return false;
      return expected === undefined || expected === null || treated === expected;
    }
  }
  return false;
}

/** null / undefined, "" or an exact spec 2.11.1 marker: carries no raw content. */
function isRetentionFree(value: unknown): boolean {
  return value === null || value === undefined || value === "" || isExactRedactionMarker(value);
}

/**
 * Paths where a name-protected event (session_manifest / *_invocation_anomaly)
 * retains call content (shape only; callers gate on content_mode). Mirrors
 * Python verify_manifest.protected_event_retained_paths.
 *
 * Genuine emitter shapes (Python and TypeScript, every surface): inputs is
 * `query` plus optionally `context` (null); outputs is `response` (null / "")
 * or `content` (null). Every inputs value other than `query` and every outputs
 * value must be null, "" or an exact 2.11.1 marker; anything else (e.g.
 * stringified attempted arguments in inputs.context) is reported. The
 * session_manifest query must be absent, "", "session_manifest" or an exact
 * marker; the anomaly query is judged by anomalyQueryIsTreated. An absent /
 * null container retains nothing; a non-object container is reported whole.
 * Paths are reported in sorted key order (cross-SDK deterministic).
 */
export function protectedEventRetainedPaths(receipt: Record<string, unknown>): string[] {
  const eventType = receipt.event_type;
  const isManifest = eventType === "session_manifest";
  if (!isManifest && !(typeof eventType === "string" && VALID_ANOMALY_EVENT_TYPES.has(eventType))) {
    return [];
  }
  const paths: string[] = [];
  for (const section of ["inputs", "outputs"] as const) {
    const container = receipt[section];
    if (container === null || container === undefined) continue;
    if (typeof container !== "object" || Array.isArray(container)) {
      paths.push(section);
      continue;
    }
    const obj = container as Record<string, unknown>;
    for (const key of Object.keys(obj).sort()) {
      const value = obj[key];
      if (section === "inputs" && key === "query") {
        if (isManifest && !(value === "session_manifest" || isRetentionFree(value))) {
          paths.push("inputs.query");
        }
        continue;
      }
      if (!isRetentionFree(value)) paths.push(`${section}.${key}`);
    }
  }
  return paths;
}

function checkRedactionMarkersCorrect(receipt: Record<string, unknown>): Check[] {
  const checks: Check[] = [];
  const contentMode = receipt.content_mode as string | null | undefined;

  // Empty/null/full: no constraint to enforce.
  if (!contentMode || contentMode === "full") {
    return checks;
  }

  const extensions = (receipt.extensions ?? {}) as Record<string, unknown>;

  // com.sanna.manifest: list fields collapse to all-redacted markers.
  const manifestExt = extensions["com.sanna.manifest"] as Record<string, unknown> | undefined;
  if (manifestExt && typeof manifestExt === "object") {
    const surfaces = (manifestExt.surfaces ?? {}) as Record<string, unknown>;
    for (const [surfaceName, surfaceVal] of Object.entries(surfaces)) {
      if (!surfaceVal || typeof surfaceVal !== "object") continue;
      const surface = surfaceVal as Record<string, unknown>;
      for (const listField of [
        "tools_delivered", "tools_suppressed",
        "patterns_delivered", "patterns_suppressed",
      ]) {
        const values = surface[listField];
        if (!Array.isArray(values)) continue;
        for (const v of values) {
          if (!isValidRedactionMarker(v, contentMode)) {
            checks.push({
              name: "redaction_markers_correct",  // SNAKE_CASE for cross-SDK parity with Python
              status: "FAIL",
              message: (
                `manifest surface '${surfaceName}' ${listField} contains ` +
                `${JSON.stringify(v)} which is not a valid ${contentMode} marker`
              ),
            });
          }
        }
      }
    }
  }

  // com.sanna.anomaly: single attempted_* field per surface variant.
  const anomalyExt = extensions["com.sanna.anomaly"] as Record<string, unknown> | undefined;
  if (anomalyExt && typeof anomalyExt === "object") {
    const eventType = (receipt.event_type as string | undefined) ?? "";
    const fieldName = ANOMALY_CAPABILITY_FIELD[eventType];
    if (fieldName && fieldName in anomalyExt) {
      const v = anomalyExt[fieldName];
      if (typeof v === "string" && !isValidRedactionMarker(v, contentMode)) {
        checks.push({
          name: "redaction_markers_correct",  // SNAKE_CASE for cross-SDK parity with Python
          status: "FAIL",
          message: (
            `anomaly extension ${fieldName} value ${JSON.stringify(v)} is ` +
            `not a valid ${contentMode} marker`
          ),
        });
      }
    }
  }

  // Anomaly inputs.query must not duplicate the protected name in cleartext
  // (spec 2.22.5 name treatment applied to the documented query shape).
  if (isAnomalyQueryEvent(receipt.event_type) && !anomalyQueryIsTreated(receipt)) {
    checks.push({
      name: "redaction_markers_correct",  // SNAKE_CASE for cross-SDK parity with Python
      status: "FAIL",
      message: (
        `anomaly inputs.query does not carry the ${contentMode} ` +
        "treated capability name (expected '<documented prefix><treated " +
        "value matching the com.sanna.anomaly field>', a spec section " +
        "2.11.1 marker, or no query)"
      ),
    });
  }

  // Protected events must not retain the attempted call's arguments/output
  // (or an undocumented manifest query) alongside the treated name.
  if (contentMode === "redacted" || contentMode === "hashes_only") {
    const eventType = receipt.event_type as string;
    for (const path of protectedEventRetainedPaths(receipt)) {
      checks.push({
        name: "redaction_markers_correct",  // SNAKE_CASE for cross-SDK parity with Python
        status: "FAIL",
        message: (
          `${eventType} receipt retains call content at ${path} under ` +
          `content_mode=${contentMode} (protected events carry only the ` +
          "documented inputs.query; every other inputs/outputs value must " +
          "be null, \"\" or an exact spec section 2.11.1 marker)"
        ),
      });
    }
  }

  if (checks.length === 0) {
    checks.push({
      name: "redaction_markers_correct",  // SNAKE_CASE for cross-SDK parity with Python
      status: "PASS",
      message: `all redaction markers conform to content_mode=${contentMode}`,
    });
  }
  return checks;
}

// -- Public: 9 checks for session_manifest receipts --

export function verifySessionManifestReceipt(receipt: Record<string, unknown>): Check[] {
  const checks: Check[] = [];
  const ext = (receipt.extensions ?? {}) as Record<string, unknown>;
  const manifest = ext["com.sanna.manifest"] as Record<string, unknown> | undefined;
  const contentMode = receipt.content_mode as string | undefined;

  // Check 1: manifest_extension_present
  if (!manifest || typeof manifest !== "object") {
    checks.push({
      name: "manifest_extension_present",
      status: "FAIL",
      message: "session_manifest receipt missing required extension 'com.sanna.manifest'",
    });
    checks.push(...checkConstitutionRef(receipt));
    checks.push(...checkEnforcementSurface(receipt, {}));
    return checks;
  }

  checks.push({
    name: "manifest_extension_present",
    status: "PASS",
    message: "extension 'com.sanna.manifest' present",
  });

  // Check 2: manifest_version_supported
  // undefined -> "None" to match Python's None string representation byte-for-byte.
  const actualVersion = manifest.version;
  const versionStr = actualVersion === undefined ? "None" : String(actualVersion);
  if (actualVersion !== "0.1") {
    checks.push({
      name: "manifest_version_supported",
      status: "FAIL",
      message: `manifest version '${versionStr}' not in supported set {'0.1'}`,
    });
  } else {
    checks.push({
      name: "manifest_version_supported",
      status: "PASS",
      message: `manifest version '${versionStr}' is supported`,
    });
  }

  // Check 3: manifest_has_at_least_one_surface
  const surfaces = manifest.surfaces as Record<string, unknown> | undefined;
  if (!surfaces || typeof surfaces !== "object" || Object.keys(surfaces).length < 1) {
    checks.push({
      name: "manifest_has_at_least_one_surface",
      status: "FAIL",
      message: "manifest 'surfaces' must contain at least one of {'mcp', 'cli', 'http'}",
    });
    checks.push(...checkConstitutionRef(receipt));
    checks.push(...checkEnforcementSurface(receipt, {}));
    return checks;
  }

  const sortedSurfaceKeys = [...Object.keys(surfaces)].sort();
  checks.push({
    name: "manifest_has_at_least_one_surface",
    status: "PASS",
    message: `manifest surfaces present: [${sortedSurfaceKeys.map((k) => `'${k}'`).join(", ")}]`,
  });

  // Checks 4, 5, 6, 7: per-surface
  const sortFails: Check[] = [];
  const reasonIssues: Check[] = [];
  const overlapFails: Check[] = [];
  const keyMismatchFails: Check[] = [];

  for (const [surfaceName, surfaceData] of Object.entries(surfaces)) {
    if (!surfaceData || typeof surfaceData !== "object") continue;
    const sd = surfaceData as Record<string, unknown>;

    const isMcp = surfaceName === "mcp";
    const deliveredField = isMcp ? "tools_delivered" : "patterns_delivered";
    const suppressedField = isMcp ? "tools_suppressed" : "patterns_suppressed";

    const delivered = (sd[deliveredField] as string[] | undefined) ?? [];
    const suppressed = (sd[suppressedField] as string[] | undefined) ?? [];
    const suppressionReasons = sd.suppression_reasons as Record<string, string> | undefined;

    // Check 4: manifest_lists_sorted
    for (const [fieldName, lst] of [[deliveredField, delivered], [suppressedField, suppressed]] as [string, string[]][]) {
      if (Array.isArray(lst) && JSON.stringify(lst) !== JSON.stringify([...lst].sort())) {
        sortFails.push({
          name: "manifest_lists_sorted",
          status: "FAIL",
          message: (
            `manifest surface '${surfaceName}' field '${fieldName}' ` +
            "is not sorted alphabetically (determinism violated)"
          ),
        });
      }
    }

    // Check 5: manifest_suppression_reasons_in_enum
    if (suppressionReasons && typeof suppressionReasons === "object") {
      for (const [, value] of Object.entries(suppressionReasons)) {
        if (!VALID_SUPPRESSION_REASONS.has(value)) {
          reasonIssues.push({
            name: "manifest_suppression_reasons_in_enum",
            status: "FAIL",
            message: (
              `manifest surface '${surfaceName}' suppression_reason ` +
              `'${value}' not in stable enum (Section 2.21)`
            ),
          });
        } else if (value === SUPPRESSION_REASON_UNKNOWN) {
          reasonIssues.push({
            name: "manifest_suppression_reasons_in_enum",
            status: "WARN",
            message: (
              `manifest surface '${surfaceName}' uses 'unknown' ` +
              "suppression_reason (documented fallback per Section 2.21)"
            ),
          });
        }
      }
    }

    // Check 6: manifest_no_overlap_delivered_suppressed
    if (contentMode !== "redacted" && Array.isArray(delivered) && Array.isArray(suppressed)) {
      const deliveredSet = new Set(delivered);
      const suppressedSet = new Set(suppressed);
      const overlap = [...deliveredSet].filter((n) => suppressedSet.has(n)).sort();
      for (const name of overlap) {
        overlapFails.push({
          name: "manifest_no_overlap_delivered_suppressed",
          status: "FAIL",
          message: (
            `manifest surface '${surfaceName}' has '${name}' in BOTH ` +
            "delivered and suppressed (anti-enumeration integrity violated)"
          ),
        });
      }
    }

    // Check 7: manifest_suppression_reasons_keys_match
    if (suppressionReasons && typeof suppressionReasons === "object" && Array.isArray(suppressed)) {
      const reasonKeys = new Set(Object.keys(suppressionReasons));
      const suppressedNames = new Set(suppressed);
      if (
        reasonKeys.size !== suppressedNames.size ||
        ![...reasonKeys].every((k) => suppressedNames.has(k))
      ) {
        const sortedReasonKeys = [...reasonKeys].sort();
        const sortedSuppressedNames = [...suppressedNames].sort();
        keyMismatchFails.push({
          name: "manifest_suppression_reasons_keys_match",
          status: "FAIL",
          message: (
            `manifest surface '${surfaceName}' suppression_reasons keys ` +
            `[${sortedReasonKeys.map((k) => `'${k}'`).join(", ")}] do not match suppressed names ` +
            `[${sortedSuppressedNames.map((k) => `'${k}'`).join(", ")}]`
          ),
        });
      }
    }
  }

  checks.push(...(sortFails.length > 0 ? sortFails : [{
    name: "manifest_lists_sorted",
    status: "PASS" as const,
    message: "all surface lists are sorted alphabetically",
  }]));

  checks.push(...(reasonIssues.length > 0 ? reasonIssues : [{
    name: "manifest_suppression_reasons_in_enum",
    status: "PASS" as const,
    message: "all suppression_reasons are in the stable enum",
  }]));

  checks.push(...(overlapFails.length > 0 ? overlapFails : [{
    name: "manifest_no_overlap_delivered_suppressed",
    status: "PASS" as const,
    message: "no overlap between delivered and suppressed",
  }]));

  checks.push(...(keyMismatchFails.length > 0 ? keyMismatchFails : [{
    name: "manifest_suppression_reasons_keys_match",
    status: "PASS" as const,
    message: "suppression_reasons keys match suppressed names",
  }]));

  // Check 8: manifest_constitution_ref_present
  checks.push(...checkConstitutionRef(receipt));

  // Check 9: manifest_enforcement_surface_consistent
  checks.push(...checkEnforcementSurface(receipt, surfaces));

  // SAN-406: redaction markers check (covers com.sanna.manifest list fields).
  checks.push(...checkRedactionMarkersCorrect(receipt));

  return checks;
}

// -- Public: 3 checks for invocation_anomaly receipts --

export function verifyInvocationAnomalyReceipt(
  receipt: Record<string, unknown>,
  receiptSet: Record<string, unknown>[] | null,
): Check[] {
  const checks: Check[] = [];
  const eventType = (receipt.event_type as string | undefined) ?? "";

  // Check 10: anomaly_event_type_in_valid_set
  if (!VALID_ANOMALY_EVENT_TYPES.has(eventType)) {
    checks.push({
      name: "anomaly_event_type_in_valid_set",
      status: "FAIL",
      message: `anomaly receipt event_type '${eventType}' not in valid set`,
    });
    return checks;
  }

  checks.push({
    name: "anomaly_event_type_in_valid_set",
    status: "PASS",
    message: `event_type '${eventType}' is in valid set`,
  });

  // SAN-406: redaction markers check (independent of receiptSet; runs early).
  checks.push(...checkRedactionMarkersCorrect(receipt));

  // Checks 11 and 12 require a receipt set
  if (receiptSet === null) {
    checks.push({
      name: "anomaly_parent_receipts_resolves_to_session_manifest",
      status: "WARN",
      message: CROSS_RECEIPT_SKIP_MSG,
    });
    checks.push({
      name: "anomaly_attempted_capability_in_parent_suppressed_or_absent",
      status: "WARN",
      message: CROSS_RECEIPT_SKIP_MSG,
    });
    return checks;
  }

  // Check 11: anomaly_parent_receipts_resolves_to_session_manifest
  const parentReceipts = (receipt.parent_receipts as string[] | undefined) ?? [];

  if (!parentReceipts.length) {
    checks.push({
      name: "anomaly_parent_receipts_resolves_to_session_manifest",
      status: "FAIL",
      message: (
        "anomaly receipt requires non-empty parent_receipts containing " +
        "the active session_manifest's full_fingerprint (spec Section 2.12)"
      ),
    });
    checks.push({
      name: "anomaly_attempted_capability_in_parent_suppressed_or_absent",
      status: "WARN",
      message: CROSS_RECEIPT_SKIP_MSG,
    });
    return checks;
  }

  const fpIndex: Record<string, Record<string, unknown>> = {};
  for (const r of receiptSet) {
    const fp = r.full_fingerprint as string | undefined;
    if (fp) fpIndex[fp] = r;
  }

  let parentManifest: Record<string, unknown> | null = null;
  for (const fp of parentReceipts) {
    const candidate = fpIndex[fp];
    if (candidate && candidate.event_type === "session_manifest") {
      parentManifest = candidate;
      break;
    }
  }

  if (parentManifest === null) {
    const parentReceiptsPyRepr = `[${parentReceipts.map((p) => `'${p}'`).join(", ")}]`;
    checks.push({
      name: "anomaly_parent_receipts_resolves_to_session_manifest",
      status: "FAIL",
      message: (
        `anomaly receipt parent_receipts ${parentReceiptsPyRepr} do not resolve ` +
        "to a session_manifest in the provided receipt set"
      ),
    });
    checks.push({
      name: "anomaly_attempted_capability_in_parent_suppressed_or_absent",
      status: "WARN",
      message: CROSS_RECEIPT_SKIP_MSG,
    });
    return checks;
  }

  checks.push({
    name: "anomaly_parent_receipts_resolves_to_session_manifest",
    status: "PASS",
    message: "anomaly receipt parent_receipts resolves to a session_manifest in the receipt set",
  });

  // Check 12: anomaly_attempted_capability_in_parent_suppressed_or_absent
  const capabilityField = ANOMALY_CAPABILITY_FIELD[eventType];
  const surfaceName = ANOMALY_SURFACE_NAME[eventType];

  const anomalyExt = ((receipt.extensions ?? {}) as Record<string, unknown>)["com.sanna.anomaly"] as Record<string, unknown> | undefined ?? {};
  const capabilityName = anomalyExt[capabilityField] as string | undefined;

  if (capabilityName === undefined || capabilityName === null) {
    checks.push({
      name: "anomaly_attempted_capability_in_parent_suppressed_or_absent",
      status: "WARN",
      message: (
        `anomaly receipt missing '${capabilityField}' in ` +
        "extensions['com.sanna.anomaly']; cannot verify capability " +
        "against parent manifest"
      ),
    });
    return checks;
  }

  const parentManifestExt = ((parentManifest.extensions ?? {}) as Record<string, unknown>)["com.sanna.manifest"] as Record<string, unknown> | undefined ?? {};
  const parentSurfaces = (parentManifestExt.surfaces ?? {}) as Record<string, unknown>;
  const parentSurface = (parentSurfaces[surfaceName] ?? {}) as Record<string, unknown>;

  const isMcp = surfaceName === "mcp";
  const suppressedField = isMcp ? "tools_suppressed" : "patterns_suppressed";
  const deliveredField = isMcp ? "tools_delivered" : "patterns_delivered";

  const suppressed = new Set((parentSurface[suppressedField] as string[] | undefined) ?? []);
  const delivered = new Set((parentSurface[deliveredField] as string[] | undefined) ?? []);

  if (suppressed.has(capabilityName)) {
    checks.push({
      name: "anomaly_attempted_capability_in_parent_suppressed_or_absent",
      status: "PASS",
      message: (
        `anomaly capability '${capabilityName}' was suppressed in parent ` +
        "session_manifest (spec-conformant anti-enumeration signal)"
      ),
    });
  } else if (delivered.has(capabilityName)) {
    checks.push({
      name: "anomaly_attempted_capability_in_parent_suppressed_or_absent",
      status: "FAIL",
      message: (
        `anomaly receipt for capability '${capabilityName}' that parent ` +
        "session_manifest declares as DELIVERED -- inconsistent receipt set"
      ),
    });
  } else {
    checks.push({
      name: "anomaly_attempted_capability_in_parent_suppressed_or_absent",
      status: "PASS",
      message: (
        `anomaly capability '${capabilityName}' was not declared in ` +
        "constitution at all (verifier cannot disambiguate from " +
        "policy-suppression on the wire; this is an informational note, " +
        "not a violation)"
      ),
    });
  }

  return checks;
}
