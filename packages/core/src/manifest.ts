/**
 * Manifest Phase 1: governed capability surface receipt builder.
 *
 * Reads a constitution and (optionally) an MCP tool catalog and produces a
 * com.sanna.manifest extension dict per v1.5 spec Section 2.20. The dict
 * flows into a session_manifest receipt emitted at session initialization.
 *
 * This module is shared composition logic. The gateway calls it for the
 * MCP surface; CLI + HTTP interceptors call it for their respective surfaces
 * in SAN-209.
 *
 * Mirrors src/sanna/manifest.py from sanna-repo SAN-202 PR #37.
 */

import { evaluateAuthority } from "./evaluator.js";
import { hashContent } from "./hashing.js";
import type { Constitution } from "./types.js";

// Stable suppression_reason enum per v1.5 spec Section 2.21
export const SUPPRESSION_REASON_CANNOT_EXECUTE = "cannot_execute";
export const SUPPRESSION_REASON_POLICY_DENIED = "policy_denied";
export const SUPPRESSION_REASON_ESCALATION_SUPPRESSED = "escalation_suppressed";
export const SUPPRESSION_REASON_SERVER_DEFAULT_DENIED = "server_default_denied";
export const SUPPRESSION_REASON_CONSTITUTION_INVALID = "constitution_invalid";
export const SUPPRESSION_REASON_CONTENT_MODE_REDACTED = "content_mode_redacted";
export const SUPPRESSION_REASON_UNKNOWN = "unknown";

export const VALID_SUPPRESSION_REASONS = new Set<string>([
  SUPPRESSION_REASON_CANNOT_EXECUTE,
  SUPPRESSION_REASON_POLICY_DENIED,
  SUPPRESSION_REASON_ESCALATION_SUPPRESSED,
  SUPPRESSION_REASON_SERVER_DEFAULT_DENIED,
  SUPPRESSION_REASON_CONSTITUTION_INVALID,
  SUPPRESSION_REASON_CONTENT_MODE_REDACTED,
  SUPPRESSION_REASON_UNKNOWN,
]);

export const MANIFEST_VERSION = "0.1";

export interface McpSurface {
  tools_delivered: string[];
  tools_suppressed: string[];
  suppression_reasons: Record<string, string>;
}

export interface CliSurface {
  patterns_delivered: string[];
  patterns_suppressed: string[];
  suppression_reasons: Record<string, string>;
  mode: string;
}

export interface HttpSurface {
  patterns_delivered: string[];
  patterns_suppressed: string[];
  suppression_reasons: Record<string, string>;
  mode: string;
}

export interface Surfaces {
  mcp?: McpSurface;
  cli?: CliSurface;
  http?: HttpSurface;
}

export interface Manifest {
  version: string;
  composition_basis: string;
  surfaces: Surfaces;
}

export interface GenerateManifestOptions {
  /**
   * Set only by an activated CLI interceptor (enforcement_surface
   * `cli_interceptor`). When the constitution declares no `cli_permissions`
   * block, the evaluator allows every invocation, so the cli surface then
   * describes that effective default: empty lists, no reasons,
   * `mode: "permissive"` -- the same bytes (and content-mode treatment) as a
   * declared empty permissive block. Default false: generic callers keep
   * omitting an undeclared cli surface. No effect when the block is declared.
   * Mirrors `cli_interceptor_active` in sanna.manifest.generate_manifest.
   */
  cliInterceptorActive?: boolean;
}

export function generateManifest(
  constitution: Constitution | null,
  mcpTools?: string[],
  surfaces?: Array<"mcp" | "cli" | "http">,
  contentMode?: "full" | "redacted" | "hashes_only",
  options: GenerateManifestOptions = {},
): Manifest {
  const surfacesDict: Partial<Record<"mcp" | "cli" | "http", Record<string, unknown>>> = {};

  if (mcpTools !== undefined) {
    surfacesDict.mcp = _generateMcpSurface(constitution, mcpTools) as unknown as Record<string, unknown>;
  }

  if (constitution !== null && (constitution.cli_permissions !== null || options.cliInterceptorActive === true)) {
    surfacesDict.cli = _generateCliSurface(constitution) as unknown as Record<string, unknown>;
  }

  if (constitution !== null && constitution.api_permissions !== null) {
    surfacesDict.http = _generateHttpSurface(constitution) as unknown as Record<string, unknown>;
  }

  if (surfaces !== undefined) {
    const allowedSet = new Set<string>(surfaces);
    for (const k of Object.keys(surfacesDict) as Array<"mcp" | "cli" | "http">) {
      if (!allowedSet.has(k)) delete surfacesDict[k];
    }
  }

  if (contentMode === "redacted") {
    for (const surface of Object.values(surfacesDict)) {
      _redactForRedactedMode(surface);
    }
  } else if (contentMode === "hashes_only") {
    for (const surface of Object.values(surfacesDict)) {
      _redactForHashesOnlyMode(surface);
    }
  }

  return {
    version: MANIFEST_VERSION,
    composition_basis: "static",
    surfaces: surfacesDict as unknown as Surfaces,
  };
}

function _redactForRedactedMode(surface: Record<string, unknown>): void {
  const suppressedList = (
    (surface.tools_suppressed as string[] | undefined) ??
    (surface.patterns_suppressed as string[] | undefined) ??
    []
  );
  const supReasonsDict = (surface.suppression_reasons as Record<string, string> | undefined) ?? {};
  const aggregate = suppressedList.map((name) => supReasonsDict[name] ?? "unknown");

  for (const listField of ["tools_delivered", "tools_suppressed", "patterns_delivered", "patterns_suppressed"]) {
    if (Array.isArray(surface[listField])) {
      const count = (surface[listField] as unknown[]).length;
      surface[listField] = Array(count).fill("<redacted>");
    }
  }

  delete surface.suppression_reasons;
  if (aggregate.length > 0) {
    surface.aggregate_suppression_reasons = aggregate;
  }
}

function _redactForHashesOnlyMode(surface: Record<string, unknown>): void {
  for (const listField of ["tools_delivered", "tools_suppressed", "patterns_delivered", "patterns_suppressed"]) {
    if (Array.isArray(surface[listField])) {
      const items = surface[listField] as string[];
      const hashed = items.map((name) => hashContent(name));
      hashed.sort();
      surface[listField] = hashed;
    }
  }

  const supReasons = surface.suppression_reasons as Record<string, string> | undefined;
  if (supReasons !== undefined && Object.keys(supReasons).length > 0) {
    const newReasons: Record<string, string> = {};
    for (const [k, v] of Object.entries(supReasons)) {
      newReasons[hashContent(k)] = v;
    }
    surface.suppression_reasons = newReasons;
  }
}

function _generateMcpSurface(
  constitution: Constitution | null,
  mcpTools: string[],
): McpSurface {
  const delivered: string[] = [];
  const suppressed: string[] = [];
  const suppressionReasons: Record<string, string> = {};

  // Fail-closed: invalid or missing constitution suppresses all tools
  if (constitution === null || constitution.authority_boundaries === null) {
    for (const name of [...mcpTools].sort()) {
      suppressed.push(name);
      suppressionReasons[name] = SUPPRESSION_REASON_CONSTITUTION_INVALID;
    }
    return {
      tools_delivered: [],
      tools_suppressed: suppressed,
      suppression_reasons: suppressionReasons,
    };
  }

  const ab = constitution.authority_boundaries;
  const escalationVisibility = ab.escalation_visibility ?? "visible";

  for (const name of [...mcpTools].sort()) {
    const decision = evaluateAuthority(name, {}, constitution);
    if (decision.decision === "halt") {
      suppressed.push(name);
      suppressionReasons[name] = SUPPRESSION_REASON_CANNOT_EXECUTE;
    } else if (decision.decision === "escalate") {
      if (escalationVisibility === "suppressed") {
        suppressed.push(name);
        suppressionReasons[name] = SUPPRESSION_REASON_ESCALATION_SUPPRESSED;
      } else {
        delivered.push(name);
      }
    } else {
      delivered.push(name);
    }
  }

  return {
    tools_delivered: delivered,
    tools_suppressed: suppressed,
    suppression_reasons: suppressionReasons,
  };
}

/**
 * Separator between an executable name and a rule position in a qualified
 * CLI selector (spec Section 2.20.4). Constitution validation rejects path
 * separators in cli_permissions binaries, so a bare executable token never
 * contains it and a qualified selector always does.
 */
export const CLI_SELECTOR_SEPARATOR = "/";

/**
 * Executable names spelled out in a bare or qualified selector: the RFC 3986
 * unreserved ASCII set. Every selector is therefore ASCII and
 * unchanged by hashContent canonicalization (NFC, line endings, whitespace
 * strip), so UTF-16 (JavaScript) and code point (Python) sorts agree and
 * hashes_only entries stay distinct. Any other name, including every
 * non-ASCII name, is qualified index-only as `/<index>`.
 */
const CLI_SELECTOR_SPELLED_BINARY = /^[A-Za-z0-9._~-]+$/;

function _qualifiedCliSelector(binary: unknown, index: number): string {
  if (typeof binary === "string" && CLI_SELECTOR_SPELLED_BINARY.test(binary)) {
    return `${binary}${CLI_SELECTOR_SEPARATOR}${index}`;
  }
  return `${CLI_SELECTOR_SEPARATOR}${index}`;
}

export interface CliRuleSelector {
  selector: string;
  /** Suppression reason, or null when the rule is delivered. */
  suppressionReason: string | null;
}

function _cliRuleSuppressionReason(authority: string, escalationVisibility: string): string | null {
  if (authority === "cannot_execute") return SUPPRESSION_REASON_CANNOT_EXECUTE;
  if (authority === "must_escalate" && escalationVisibility === "suppressed") {
    return SUPPRESSION_REASON_ESCALATION_SUPPRESSED;
  }
  return null;
}

/**
 * Session manifest selector and suppression reason for each CLI rule
 * (spec Section 2.20.4), aligned by position with cli_permissions.commands.
 *
 * An executable with an unreserved ASCII name (`[A-Za-z0-9._~-]+`) whose
 * rules all share one listing (delivered, or suppressed for the same reason)
 * keeps its bare name as the selector for each of them, which is the
 * historical token; those rules deliberately share it. Bare selectors are
 * therefore portable too: canonicalization-invariant and identically sorted
 * by code point and UTF-16. Otherwise each rule is qualified by its 0-based
 * position in cli_permissions.commands: `<binary>/<index>` when the name is
 * unreserved ASCII (e.g. `echo/2`), else index-only `/<index>`, even when
 * all of its rules share one listing.
 * Rule ids and argv patterns are not part of a selector. A selector names
 * declared rules; it does not by itself grant or deny every argument list
 * for the executable. Mirrors sanna.manifest.cli_rule_selectors.
 */
export function cliRuleSelectors(constitution: Constitution): CliRuleSelector[] {
  const cp = constitution.cli_permissions;
  if (!cp) return [];

  const escalationVisibility =
    constitution.authority_boundaries?.escalation_visibility ?? "visible";

  const reasons = cp.commands.map((cmd) =>
    _cliRuleSuppressionReason(cmd.authority, escalationVisibility),
  );
  const listings = new Map<unknown, Set<string | null>>();
  cp.commands.forEach((cmd, index) => {
    let seen = listings.get(cmd.binary);
    if (seen === undefined) {
      seen = new Set();
      listings.set(cmd.binary, seen);
    }
    seen.add(reasons[index]);
  });

  return cp.commands.map((cmd, index) => {
    const binary: unknown = cmd.binary;
    // Bare only for portable names (the same predicate as spelled-out
    // qualified selectors, which also excludes the separator); any other
    // name uses the existing index-only spelling even when all its rules
    // share one listing.
    const bare =
      typeof binary === "string" &&
      CLI_SELECTOR_SPELLED_BINARY.test(binary) &&
      listings.get(binary)!.size === 1;
    return {
      selector: bare ? (binary as string) : _qualifiedCliSelector(binary, index),
      suppressionReason: reasons[index],
    };
  });
}

/**
 * Raw (untreated) selectors of suppressed CLI rules, keyed by position.
 * CLI interceptor anomaly state: an invocation is an anomaly candidate only
 * when the evaluator's first-matching rule (`command_index`) is a key here.
 * Sourced from the constitution, never from the content-mode-treated
 * manifest extension (same rationale as getSuppressedPatterns).
 */
export function suppressedCliRuleSelectors(constitution: Constitution): Map<number, string> {
  const out = new Map<number, string>();
  cliRuleSelectors(constitution).forEach(({ selector, suppressionReason }, index) => {
    if (suppressionReason !== null) out.set(index, selector);
  });
  return out;
}

function _generateCliSurface(constitution: Constitution): CliSurface {
  const cp = constitution.cli_permissions;
  // List entries are rule selectors (spec Section 2.20.4); each is listed once.
  const delivered = new Set<string>();
  const suppressed = new Set<string>();
  // A Map, not a plain object: selectors are policy-supplied strings, and
  // dynamic assignment of a key such as `__proto__` would set the prototype
  // (dropping the entry) instead of recording the reason.
  const suppressionReasons = new Map<string, string>();

  for (const { selector, suppressionReason } of cliRuleSelectors(constitution)) {
    if (suppressionReason === null) {
      delivered.add(selector);
    } else {
      suppressed.add(selector);
      suppressionReasons.set(selector, suppressionReason);
    }
  }

  return {
    patterns_delivered: [...delivered].sort(),
    patterns_suppressed: [...suppressed].sort(),
    // Object.fromEntries defines own data properties, so every key
    // (including `__proto__`) is an own enumerable entry for JSON and the
    // redacted / hashes_only treatments.
    suppression_reasons: Object.fromEntries(suppressionReasons),
    // An active interceptor without CLI declarations allows calls by default.
    mode: cp?.mode ?? "permissive",
  };
}

function _generateHttpSurface(constitution: Constitution): HttpSurface {
  const ap = constitution.api_permissions;
  if (ap === null) {
    return { patterns_delivered: [], patterns_suppressed: [], suppression_reasons: {}, mode: "strict" };
  }

  const escalationVisibility =
    constitution.authority_boundaries?.escalation_visibility ?? "visible";

  const delivered: string[] = [];
  const suppressed: string[] = [];
  const suppressionReasons: Record<string, string> = {};

  for (const ep of ap.endpoints) {
    const pattern = ep.url_pattern;
    if (ep.authority === "cannot_execute") {
      suppressed.push(pattern);
      suppressionReasons[pattern] = SUPPRESSION_REASON_CANNOT_EXECUTE;
    } else if (ep.authority === "must_escalate") {
      if (escalationVisibility === "suppressed") {
        suppressed.push(pattern);
        suppressionReasons[pattern] = SUPPRESSION_REASON_ESCALATION_SUPPRESSED;
      } else {
        delivered.push(pattern);
      }
    } else {
      delivered.push(pattern);
    }
  }

  return {
    patterns_delivered: [...delivered].sort(),
    patterns_suppressed: [...suppressed].sort(),
    suppression_reasons: suppressionReasons,
    mode: ap.mode,
  };
}

/**
 * SAN-487: return the RAW (unredacted) set of suppressed patterns from
 * constitution data, for use as interceptor enforcement state.
 *
 * MUST be called by CLI/HTTP interceptors instead of reading
 * `patterns_suppressed` from `generateManifest(...)` output -- because that
 * output is subject to `content_mode` redaction (under redacted mode,
 * `patterns_suppressed` becomes `["<redacted>"]`, breaking enforcement).
 *
 * Mirrors sanna-repo's `sanna.manifest.get_suppressed_patterns` (SAN-487 PR 1
 * @ 2c02f76) with the same authority semantics. Cross-SDK behavioral parity:
 * given the same constitution, both helpers MUST return identical sets.
 *
 * Suppression rules (same as `_generateCliSurface` / `_generateHttpSurface`):
 * - `cannot_execute` authority -> suppressed
 * - `must_escalate` authority + `escalation_visibility === "suppressed"` -> suppressed
 * - any other case -> NOT suppressed
 *
 * For "cli" this returns the raw `binary` of every suppressed rule, a coarser
 * view than the manifest's per-rule selectors (protocol §2.20.4): an
 * executable with both allowed and suppressed argv rules is returned here
 * even though some of its invocations are allowed, and its names are not
 * manifest list entries (the manifest may spell them `echo/1` or index-only
 * `/1`). Do not match these against manifest lists or treat membership as
 * "every invocation is denied". The CLI interceptor keys anomaly decisions on
 * the evaluator's matched rule via `suppressedCliRuleSelectors`; this helper
 * is unchanged for existing callers.
 *
 * @param constitution The constitution with cli_permissions / api_permissions /
 *   authority_boundaries.
 * @param surface One of "cli" or "http".
 * @returns `Set<string>` of pattern strings (binaries for cli, URL patterns
 *   for http) that are suppressed under the constitution's authority rules.
 */
export function getSuppressedPatterns(
  constitution: Constitution,
  surface: "cli" | "http",
): Set<string> {
  const escalationVisibility =
    constitution.authority_boundaries?.escalation_visibility ?? "visible";

  const suppressed = new Set<string>();

  if (surface === "cli") {
    const cp = constitution.cli_permissions;
    if (cp === null) {
      return suppressed;
    }
    for (const cmd of cp.commands) {
      if (cmd.authority === "cannot_execute") {
        suppressed.add(cmd.binary);
      } else if (
        cmd.authority === "must_escalate" &&
        escalationVisibility === "suppressed"
      ) {
        suppressed.add(cmd.binary);
      }
    }
    return suppressed;
  }

  if (surface === "http") {
    const ap = constitution.api_permissions;
    if (ap === null) {
      return suppressed;
    }
    for (const ep of ap.endpoints) {
      if (ep.authority === "cannot_execute") {
        suppressed.add(ep.url_pattern);
      } else if (
        ep.authority === "must_escalate" &&
        escalationVisibility === "suppressed"
      ) {
        suppressed.add(ep.url_pattern);
      }
    }
    return suppressed;
  }

  // Defensive: TypeScript's "cli" | "http" union prevents this at compile
  // time, but throw at runtime if a string was passed at a type-erased
  // boundary (e.g., from JSON).
  throw new Error(
    `unknown surface ${JSON.stringify(surface)}; expected "cli" or "http"`,
  );
}
