/**
 * Sanna Protocol — Constitution module
 *
 * Load, parse, validate, and verify constitution YAML documents.
 * See Sanna specification v1.0, Section 6.
 */

import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import yaml from "js-yaml";
import type { KeyObject } from "node:crypto";

import { canonicalize, hashContent, hashObj } from "./hashing.js";
import { sign, verify, getKeyId, sanitizeForSigning, assertEd25519Key, isEd25519Key } from "./crypto.js";
import type {
  Constitution,
  Boundary,
  HaltCondition,
  TrustTiers,
  TrustedSources,
  Provenance,
  ConstitutionSignature,
  AgentIdentity,
  Invariant,
  AuthorityBoundaries,
  AnomalyTracking,
  EscalationRule,
  EscalationTargetConfig,
  CliPermissions,
  CliCommand,
  CliInvariant,
  ApiPermissions,
  ApiEndpoint,
  ApiInvariant,
  Composition,
  ReasoningConfig,
  GLCCheckConfig,
  GLCMinimumSubstanceConfig,
  GLCNoParrotingConfig,
  GLCLLMCoherenceConfig,
  JudgeConfig,
} from "./types.js";

// ── Constants ────────────────────────────────────────────────────────

const VALID_CATEGORIES = new Set([
  "scope", "authorization", "confidentiality", "safety", "compliance", "custom",
]);
const VALID_SEVERITIES = new Set(["critical", "high", "medium", "low", "info"]);
const VALID_ENFORCEMENT = new Set(["halt", "warn", "log"]);

const BOUNDARY_ID_RE = /^B\d{3}$/;
const HALT_ID_RE = /^H\d{3}$/;
const ISO8601_RE = /^\d{4}-\d{2}-\d{2}/;

const DANGEROUS_KEYS = new Set(["__proto__", "constructor", "prototype"]);
function isDangerousKey(key: string): boolean {
  return DANGEROUS_KEYS.has(key) || key.startsWith("__");
}

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

/**
 * True when `v` is made only of JSON values (string, number, boolean, null,
 * arrays, plain objects). Anything else (e.g. a Date from an unquoted YAML
 * timestamp) would canonicalize to `{}` and so escape the signature.
 */
function isJsonPlain(v: unknown): boolean {
  if (v === null || typeof v === "string" || typeof v === "number" || typeof v === "boolean") return true;
  if (Array.isArray(v)) return v.every(isJsonPlain);
  if (isPlainRecord(v)) return Object.values(v).every(isJsonPlain);
  return false;
}

// ── Validation ───────────────────────────────────────────────────────

export function validateConstitutionData(data: Record<string, unknown>): string[] {
  const errors: string[] = [];

  for (const key of ["identity", "provenance", "boundaries"]) {
    if (!(key in data)) errors.push(`Missing required field: ${key}`);
  }
  if (errors.length) return errors;

  // Identity
  const identity = data.identity as Record<string, unknown> | undefined;
  if (!identity || typeof identity !== "object") {
    errors.push("identity must be an object");
  } else {
    if (!identity.agent_name) errors.push("identity.agent_name is required");
    if (!identity.domain) errors.push("identity.domain is required");
    // identity_claims (optional): kept verbatim and bound by the v2 signature,
    // so each claim must be a plain JSON object the canonical form can bind.
    const claims = identity.identity_claims;
    if (claims !== undefined && claims !== null) {
      if (!Array.isArray(claims)) {
        errors.push("identity.identity_claims must be a list");
      } else {
        for (let i = 0; i < claims.length; i++) {
          if (!isPlainRecord(claims[i])) {
            errors.push(`identity.identity_claims[${i}] must be an object`);
          } else if (!isJsonPlain(claims[i])) {
            errors.push(
              `identity.identity_claims[${i}] contains a non-JSON value (quote YAML timestamps as strings)`,
            );
          }
        }
      }
    }
  }

  // Embedded approval chain (optional): kept verbatim, never author-signed.
  const approval = data.approval;
  if (approval !== undefined && approval !== null && !isPlainRecord(approval)) {
    errors.push("approval must be an object");
  }

  // Provenance
  const prov = data.provenance as Record<string, unknown> | undefined;
  if (!prov || typeof prov !== "object") {
    errors.push("provenance must be an object");
  } else {
    if (!prov.authored_by) errors.push("provenance.authored_by is required");
    let approvedBy = prov.approved_by;
    if (typeof approvedBy === "string") approvedBy = [approvedBy];
    if (!Array.isArray(approvedBy) || approvedBy.length === 0) {
      errors.push("provenance.approved_by must have at least one entry");
    }
    const approvalDate = String(prov.approval_date ?? "");
    if (!approvalDate) {
      errors.push("provenance.approval_date is required");
    } else if (!ISO8601_RE.test(approvalDate)) {
      errors.push(`provenance.approval_date is not valid ISO 8601: ${approvalDate}`);
    }
    if (!prov.approval_method) errors.push("provenance.approval_method is required");
  }

  // Boundaries
  const boundaries = data.boundaries;
  if (!Array.isArray(boundaries) || boundaries.length === 0) {
    errors.push("boundaries must contain at least one boundary");
  } else {
    const seenIds = new Set<string>();
    for (let i = 0; i < boundaries.length; i++) {
      const b = boundaries[i] as Record<string, unknown>;
      if (!b || typeof b !== "object") {
        errors.push(`boundaries[${i}] must be an object`);
        continue;
      }
      const bid = String(b.id ?? "");
      if (!BOUNDARY_ID_RE.test(bid)) {
        errors.push(`boundaries[${i}].id '${bid}' must match B### pattern`);
      }
      if (seenIds.has(bid)) errors.push(`Duplicate boundary ID: ${bid}`);
      seenIds.add(bid);
      if (!b.description) errors.push(`boundaries[${i}].description is required`);
      if (!VALID_CATEGORIES.has(String(b.category ?? ""))) {
        errors.push(`boundaries[${i}].category '${b.category}' is invalid`);
      }
      if (!VALID_SEVERITIES.has(String(b.severity ?? ""))) {
        errors.push(`boundaries[${i}].severity '${b.severity}' is invalid`);
      }
    }
  }

  // Halt conditions (optional)
  const haltConditions = data.halt_conditions;
  if (Array.isArray(haltConditions)) {
    const seenHids = new Set<string>();
    for (let i = 0; i < haltConditions.length; i++) {
      const h = haltConditions[i] as Record<string, unknown>;
      if (!h || typeof h !== "object") {
        errors.push(`halt_conditions[${i}] must be an object`);
        continue;
      }
      const hid = String(h.id ?? "");
      if (!HALT_ID_RE.test(hid)) {
        errors.push(`halt_conditions[${i}].id '${hid}' must match H### pattern`);
      }
      if (seenHids.has(hid)) errors.push(`Duplicate halt condition ID: ${hid}`);
      seenHids.add(hid);
      if (!h.trigger) errors.push(`halt_conditions[${i}].trigger is required`);
      if (!h.escalate_to) errors.push(`halt_conditions[${i}].escalate_to is required`);
      if (!VALID_SEVERITIES.has(String(h.severity ?? ""))) {
        errors.push(`halt_conditions[${i}].severity '${h.severity}' is invalid`);
      }
      if (!VALID_ENFORCEMENT.has(String(h.enforcement ?? ""))) {
        errors.push(`halt_conditions[${i}].enforcement '${h.enforcement}' is invalid`);
      }
    }
  }

  // Invariants (optional)
  const invariants = data.invariants;
  if (Array.isArray(invariants)) {
    const seenInvIds = new Set<string>();
    for (let i = 0; i < invariants.length; i++) {
      const inv = invariants[i] as Record<string, unknown>;
      if (!inv || typeof inv !== "object") {
        errors.push(`invariants[${i}] must be an object`);
        continue;
      }
      const invId = String(inv.id ?? "");
      if (!invId) errors.push(`invariants[${i}].id is required`);
      if (seenInvIds.has(invId)) errors.push(`Duplicate invariant ID: ${invId}`);
      seenInvIds.add(invId);
      if (!inv.rule) errors.push(`invariants[${i}].rule is required`);
      if (!VALID_ENFORCEMENT.has(String(inv.enforcement ?? ""))) {
        errors.push(`invariants[${i}].enforcement '${inv.enforcement}' is invalid`);
      }
    }
  }

  // CLI permissions (optional, v1.2+)
  const cliPerms = data.cli_permissions;
  if (cliPerms !== undefined && cliPerms !== null) {
    if (typeof cliPerms !== "object" || Array.isArray(cliPerms)) {
      errors.push("cli_permissions must be an object");
    } else {
      const cp = cliPerms as Record<string, unknown>;
      const cpMode = cp.mode ?? "strict";
      if (cpMode !== "strict" && cpMode !== "permissive") {
        errors.push(`cli_permissions.mode '${cpMode}' must be 'strict' or 'permissive'`);
      }
      const cpJr = cp.justification_required;
      if (cpJr !== undefined && cpJr !== null && typeof cpJr !== "boolean") {
        errors.push("cli_permissions.justification_required must be a boolean");
      }

      const cmds = cp.commands ?? [];
      if (!Array.isArray(cmds)) {
        errors.push("cli_permissions.commands must be an array");
      } else {
        const seenCmdIds = new Set<string>();
        for (let i = 0; i < cmds.length; i++) {
          const cmd = cmds[i] as Record<string, unknown>;
          if (!cmd || typeof cmd !== "object") {
            errors.push(`cli_permissions.commands[${i}] must be an object`);
            continue;
          }
          const cmdId = String(cmd.id ?? "");
          if (!cmdId) errors.push(`cli_permissions.commands[${i}].id is required`);
          if (seenCmdIds.has(cmdId)) errors.push(`Duplicate cli_permissions command ID: ${cmdId}`);
          seenCmdIds.add(cmdId);

          const binary = String(cmd.binary ?? "");
          if (!binary) errors.push(`cli_permissions.commands[${i}].binary is required`);
          if (/[/\\*?]/.test(binary)) {
            errors.push(`cli_permissions.commands[${i}].binary must not contain path separators or wildcards`);
          }

          const cmdAuth = cmd.authority;
          if (!["can_execute", "must_escalate", "cannot_execute"].includes(String(cmdAuth ?? ""))) {
            errors.push(`cli_permissions.commands[${i}].authority '${cmdAuth}' must be 'can_execute', 'must_escalate', or 'cannot_execute'`);
          }
        }
      }

      const cpInvs = cp.invariants ?? [];
      if (!Array.isArray(cpInvs)) {
        errors.push("cli_permissions.invariants must be an array");
      } else {
        const seenCpInvIds = new Set<string>();
        for (let i = 0; i < cpInvs.length; i++) {
          const inv = cpInvs[i] as Record<string, unknown>;
          if (!inv || typeof inv !== "object") {
            errors.push(`cli_permissions.invariants[${i}] must be an object`);
            continue;
          }
          const cpInvId = String(inv.id ?? "");
          if (!cpInvId) errors.push(`cli_permissions.invariants[${i}].id is required`);
          if (seenCpInvIds.has(cpInvId)) errors.push(`Duplicate cli_permissions invariant ID: ${cpInvId}`);
          seenCpInvIds.add(cpInvId);
          if (!inv.description) errors.push(`cli_permissions.invariants[${i}].description is required`);
          const cpVerdict = inv.verdict;
          if (cpVerdict !== "halt" && cpVerdict !== "warn") {
            errors.push(`cli_permissions.invariants[${i}].verdict '${cpVerdict}' must be 'halt' or 'warn'`);
          }
        }
      }
    }
  }

  // API permissions (optional, v1.2+)
  const VALID_HTTP_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "*"]);
  const apiPerms = data.api_permissions;
  if (apiPerms !== undefined && apiPerms !== null) {
    if (typeof apiPerms !== "object" || Array.isArray(apiPerms)) {
      errors.push("api_permissions must be an object");
    } else {
      const ap = apiPerms as Record<string, unknown>;
      const apMode = ap.mode ?? "strict";
      if (apMode !== "strict" && apMode !== "permissive") {
        errors.push(`api_permissions.mode '${apMode}' must be 'strict' or 'permissive'`);
      }
      const apJr = ap.justification_required;
      if (apJr !== undefined && apJr !== null && typeof apJr !== "boolean") {
        errors.push("api_permissions.justification_required must be a boolean");
      }

      const endpoints = ap.endpoints ?? [];
      if (!Array.isArray(endpoints)) {
        errors.push("api_permissions.endpoints must be an array");
      } else {
        const seenEpIds = new Set<string>();
        for (let i = 0; i < endpoints.length; i++) {
          const ep = endpoints[i] as Record<string, unknown>;
          if (!ep || typeof ep !== "object") {
            errors.push(`api_permissions.endpoints[${i}] must be an object`);
            continue;
          }
          const epId = String(ep.id ?? "");
          if (!epId) errors.push(`api_permissions.endpoints[${i}].id is required`);
          if (seenEpIds.has(epId)) errors.push(`Duplicate api_permissions endpoint ID: ${epId}`);
          seenEpIds.add(epId);
          if (!ep.url_pattern) errors.push(`api_permissions.endpoints[${i}].url_pattern is required`);

          const epAuth = ep.authority;
          if (!["can_execute", "must_escalate", "cannot_execute"].includes(String(epAuth ?? ""))) {
            errors.push(`api_permissions.endpoints[${i}].authority '${epAuth}' must be 'can_execute', 'must_escalate', or 'cannot_execute'`);
          }

          const methods = ep.methods;
          if (methods !== undefined && methods !== null) {
            if (!Array.isArray(methods)) {
              errors.push(`api_permissions.endpoints[${i}].methods must be an array`);
            } else {
              for (let j = 0; j < methods.length; j++) {
                if (!VALID_HTTP_METHODS.has(String(methods[j]))) {
                  errors.push(`api_permissions.endpoints[${i}].methods[${j}] '${methods[j]}' is not a valid HTTP method`);
                }
              }
            }
          }
        }
      }

      const apInvs = ap.invariants ?? [];
      if (!Array.isArray(apInvs)) {
        errors.push("api_permissions.invariants must be an array");
      } else {
        const seenApInvIds = new Set<string>();
        for (let i = 0; i < apInvs.length; i++) {
          const inv = apInvs[i] as Record<string, unknown>;
          if (!inv || typeof inv !== "object") {
            errors.push(`api_permissions.invariants[${i}] must be an object`);
            continue;
          }
          const apInvId = String(inv.id ?? "");
          if (!apInvId) errors.push(`api_permissions.invariants[${i}].id is required`);
          if (seenApInvIds.has(apInvId)) errors.push(`Duplicate api_permissions invariant ID: ${apInvId}`);
          seenApInvIds.add(apInvId);
          if (!inv.description) errors.push(`api_permissions.invariants[${i}].description is required`);
          const apVerdict = inv.verdict;
          if (apVerdict !== "halt" && apVerdict !== "warn") {
            errors.push(`api_permissions.invariants[${i}].verdict '${apVerdict}' must be 'halt' or 'warn'`);
          }
        }
      }
    }
  }

  // Authority boundaries (optional)
  const ab = data.authority_boundaries;
  if (ab != null) {
    if (typeof ab !== "object" || Array.isArray(ab)) {
      errors.push("authority_boundaries must be an object");
    } else {
      const abObj = ab as Record<string, unknown>;
      for (const key of ["cannot_execute", "can_execute"]) {
        if (key in abObj && !Array.isArray(abObj[key])) {
          errors.push(`authority_boundaries.${key} must be a list`);
        }
      }
      const mustEsc = abObj.must_escalate;
      if (mustEsc !== undefined && !Array.isArray(mustEsc)) {
        errors.push("authority_boundaries.must_escalate must be a list");
      } else if (Array.isArray(mustEsc)) {
        for (let i = 0; i < mustEsc.length; i++) {
          const rule = mustEsc[i] as Record<string, unknown>;
          if (!rule || typeof rule !== "object") {
            errors.push(`authority_boundaries.must_escalate[${i}] must be an object`);
          } else if (!rule.condition) {
            errors.push(`authority_boundaries.must_escalate[${i}].condition is required`);
          }
        }
      }
      const ev = abObj.escalation_visibility;
      if (ev !== undefined && ev !== "visible" && ev !== "suppressed") {
        errors.push(`authority_boundaries.escalation_visibility '${ev}' must be 'visible' or 'suppressed'`);
      }
    }
  }

  // Composition (optional, v1.5+)
  const composition = data.composition;
  if (composition !== undefined && composition !== null) {
    if (typeof composition !== "object" || Array.isArray(composition)) {
      errors.push("composition must be an object");
    } else {
      const compObj = composition as Record<string, unknown>;
      const compEv = compObj.escalation_visibility;
      if (compEv !== undefined && compEv !== "visible" && compEv !== "suppressed") {
        errors.push(`composition.escalation_visibility '${compEv}' must be 'visible' or 'suppressed'`);
      }
    }
  }

  return errors;
}

// ── Parsing ──────────────────────────────────────────────────────────

export function parseConstitution(data: Record<string, unknown>): Constitution {
  const errors = validateConstitutionData(data);
  if (errors.length) {
    throw new Error(`Invalid constitution: ${errors.join("; ")}`);
  }

  const schemaVersion = String(
    data.sanna_constitution ?? data.schema_version ?? "0.1.0",
  );

  // Identity
  const identityData = data.identity as Record<string, unknown>;
  const knownIdentityKeys = new Set(["agent_name", "domain", "description", "identity_claims"]);
  const extensions: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(identityData)) {
    if (!knownIdentityKeys.has(k) && !isDangerousKey(k)) extensions[k] = v;
  }
  const identity: AgentIdentity = {
    agent_name: String(identityData.agent_name),
    domain: String(identityData.domain),
    description: String(identityData.description ?? ""),
    extensions,
  };
  // Retained exactly as authored (validated above); only set when present so
  // claim-free constitutions keep their historical parsed shape.
  if ("identity_claims" in identityData) {
    identity.identity_claims = structuredClone(
      identityData.identity_claims as Record<string, unknown>[] | null,
    );
  }

  // Provenance
  const provData = data.provenance as Record<string, unknown>;
  let approvedBy = provData.approved_by;
  if (typeof approvedBy === "string") approvedBy = [approvedBy];

  let provSignature: ConstitutionSignature | null = null;
  const sigData = provData.signature as Record<string, unknown> | undefined;
  if (sigData && typeof sigData === "object") {
    provSignature = {
      value: (sigData.value as string) ?? null,
      key_id: (sigData.key_id as string) ?? null,
      signed_by: (sigData.signed_by as string) ?? null,
      signed_at: (sigData.signed_at as string) ?? null,
      scheme: String(sigData.scheme ?? "constitution_sig_v1"),
    };
  }

  const provenance: Provenance = {
    authored_by: String(provData.authored_by),
    approved_by: approvedBy as string[],
    approval_date: String(provData.approval_date),
    approval_method: String(provData.approval_method),
    change_history: (provData.change_history as Record<string, string>[]) ?? [],
    signature: provSignature,
  };

  // Boundaries
  const boundaries: Boundary[] = (data.boundaries as Record<string, unknown>[]).map((b) => ({
    id: String(b.id),
    description: String(b.description),
    category: String(b.category) as Boundary["category"],
    severity: String(b.severity) as Boundary["severity"],
  }));

  // Trust tiers
  const trustData = (data.trust_tiers ?? {}) as Record<string, unknown>;
  const trustTiers: TrustTiers = {
    autonomous: (trustData.autonomous as string[]) ?? [],
    requires_approval: (trustData.requires_approval as string[]) ?? [],
    prohibited: (trustData.prohibited as string[]) ?? [],
  };

  // Halt conditions
  const haltConditions: HaltCondition[] = ((data.halt_conditions ?? []) as Record<string, unknown>[]).map((h) => ({
    id: String(h.id),
    trigger: String(h.trigger),
    escalate_to: String(h.escalate_to),
    severity: String(h.severity) as HaltCondition["severity"],
    enforcement: String(h.enforcement) as HaltCondition["enforcement"],
  }));

  // Invariants
  const invariants: Invariant[] = ((data.invariants ?? []) as Record<string, unknown>[]).map((inv) => ({
    id: String(inv.id),
    rule: String(inv.rule),
    enforcement: String(inv.enforcement) as Invariant["enforcement"],
    check: inv.check != null ? String(inv.check) : null,
  }));

  // Authority boundaries
  let authorityBoundaries: AuthorityBoundaries | null = null;
  const abData = data.authority_boundaries as Record<string, unknown> | undefined;
  if (abData && typeof abData === "object") {
    const etData = (data.escalation_targets ?? {}) as Record<string, unknown>;
    const defaultEscalation = String(etData.default ?? "log");

    const mustEscalate: EscalationRule[] = ((abData.must_escalate ?? []) as Record<string, unknown>[]).map((rule) => {
      let target: EscalationTargetConfig | null = null;
      const targetData = rule.target as Record<string, unknown> | undefined;
      if (targetData && typeof targetData === "object") {
        target = {
          type: String(targetData.type ?? "log") as EscalationTargetConfig["type"],
          url: targetData.url as string | undefined,
          handler: targetData.handler as string | undefined,
        };
      }
      return { condition: String(rule.condition ?? ""), target };
    });

    const anomalyTrackingData = abData.anomaly_tracking as Record<string, unknown> | undefined;
    const anomalyTracking: AnomalyTracking = {
      cli: Boolean(anomalyTrackingData?.cli ?? false),
      http: Boolean(anomalyTrackingData?.http ?? false),
    };

    authorityBoundaries = {
      cannot_execute: (abData.cannot_execute as string[]) ?? [],
      must_escalate: mustEscalate,
      can_execute: (abData.can_execute as string[]) ?? [],
      default_escalation: defaultEscalation,
      escalation_visibility: (abData.escalation_visibility as "visible" | "suppressed" | undefined) ?? "visible",
      anomaly_tracking: anomalyTracking,
    };
  }

  // Composition (optional, v1.5+)
  let composition: Composition | null = null;
  const compData = data.composition as Record<string, unknown> | undefined;
  if (compData && typeof compData === "object") {
    composition = {
      escalation_visibility: (compData.escalation_visibility as "visible" | "suppressed" | undefined) ?? "visible",
    };
  }

  // CLI permissions
  const cliPermsData = data.cli_permissions as Record<string, unknown> | undefined;
  let cliPermissions: CliPermissions | null = null;
  if (cliPermsData && typeof cliPermsData === "object") {
    const commands: CliCommand[] = [];
    const rawCommands = (cliPermsData.commands as Record<string, unknown>[]) ?? [];
    for (const cmd of rawCommands) {
      if (cmd && typeof cmd === "object") {
        commands.push({
          id: (cmd.id as string) ?? "",
          binary: (cmd.binary as string) ?? "",
          authority: (cmd.authority as "can_execute" | "must_escalate" | "cannot_execute") ?? "can_execute",
          argv_pattern: (cmd.argv_pattern as string) ?? "*",
          description: (cmd.description as string) ?? "",
          escalation_target: cmd.escalation_target as string | undefined,
        });
      }
    }

    const cliInvariants: CliInvariant[] = [];
    const rawInvariants = (cliPermsData.invariants as Record<string, unknown>[]) ?? [];
    for (const inv of rawInvariants) {
      if (inv && typeof inv === "object") {
        cliInvariants.push({
          id: (inv.id as string) ?? "",
          description: (inv.description as string) ?? "",
          verdict: (inv.verdict as "halt" | "warn") ?? "halt",
          pattern: inv.pattern as string | undefined,
          condition: inv.condition as string | undefined,
        });
      }
    }

    cliPermissions = {
      mode: (cliPermsData.mode as "strict" | "permissive") ?? "strict",
      justification_required: (cliPermsData.justification_required as boolean) ?? true,
      inspect_scripts: Boolean(cliPermsData.inspect_scripts ?? false),
      commands,
      invariants: cliInvariants,
    };
  }

  // API permissions
  const apiPermsData = data.api_permissions as Record<string, unknown> | undefined;
  let apiPermissions: ApiPermissions | null = null;
  if (apiPermsData && typeof apiPermsData === "object") {
    const endpoints: ApiEndpoint[] = [];
    const rawEndpoints = (apiPermsData.endpoints as Record<string, unknown>[]) ?? [];
    for (const ep of rawEndpoints) {
      if (ep && typeof ep === "object") {
        endpoints.push({
          id: (ep.id as string) ?? "",
          url_pattern: (ep.url_pattern as string) ?? "",
          authority: (ep.authority as "can_execute" | "must_escalate" | "cannot_execute") ?? "can_execute",
          methods: (ep.methods as string[]) ?? ["*"],
          description: (ep.description as string) ?? "",
          escalation_target: ep.escalation_target as string | undefined,
        });
      }
    }

    const apiInvariants: ApiInvariant[] = [];
    const rawApiInvariants = (apiPermsData.invariants as Record<string, unknown>[]) ?? [];
    for (const inv of rawApiInvariants) {
      if (inv && typeof inv === "object") {
        apiInvariants.push({
          id: (inv.id as string) ?? "",
          description: (inv.description as string) ?? "",
          verdict: (inv.verdict as "halt" | "warn") ?? "halt",
          pattern: inv.pattern as string | undefined,
        });
      }
    }

    apiPermissions = {
      mode: (apiPermsData.mode as "strict" | "permissive") ?? "strict",
      justification_required: (apiPermsData.justification_required as boolean) ?? true,
      endpoints,
      invariants: apiInvariants,
    };
  }

  // Trusted sources
  let trustedSources: TrustedSources | null = null;
  const tsData = data.trusted_sources as Record<string, unknown> | undefined;
  if (tsData && typeof tsData === "object") {
    trustedSources = {
      tier_1: (tsData.tier_1 as string[]) ?? [],
      tier_2: (tsData.tier_2 as string[]) ?? [],
      tier_3: (tsData.tier_3 as string[]) ?? [],
      untrusted: (tsData.untrusted as string[]) ?? [],
    };
  }

  // Version (default "1.0")
  const version = data.version != null ? String(data.version) : "1.0";

  // Reasoning config (v1.1+)
  let reasoning: ReasoningConfig | null = null;
  const reasoningData = data.reasoning as Record<string, unknown> | undefined;
  if (reasoningData && typeof reasoningData === "object") {
    const checksRaw = (reasoningData.checks as Record<string, Record<string, unknown>>) ?? {};
    const checks: Record<string, GLCCheckConfig | GLCMinimumSubstanceConfig | GLCNoParrotingConfig | GLCLLMCoherenceConfig> = {};
    for (const [name, checkData] of Object.entries(checksRaw)) {
      if (checkData && typeof checkData === "object") {
        const enabled = Boolean(checkData.enabled ?? true);
        // Sparse GLC-005 (numbered or alias name) authoring only timeout_ms and/or
        // judge_override is also LLM coherence. Detection requires a non-null
        // authored option so configs without one keep their historical shape.
        const sparseLlmCoherence =
          (_UNNUMBERED_TO_NUMBERED[name] ?? name) === "glc_005_llm_coherence" &&
          (checkData.timeout_ms != null || checkData.judge_override != null);
        if ("score_threshold" in checkData || "enabled_for" in checkData || sparseLlmCoherence) {
          const c: GLCLLMCoherenceConfig = {
            enabled,
            enabled_for: (checkData.enabled_for as string[]) ?? ["must_escalate"],
            timeout_ms: (checkData.timeout_ms as number) ?? 2000,
            score_threshold: (checkData.score_threshold as number) ?? 0.6,
            judge_override: (checkData.judge_override as Record<string, unknown>) ?? null,
          };
          checks[name] = c;
        } else if ("blocklist" in checkData) {
          const c: GLCNoParrotingConfig = {
            enabled,
            blocklist: (checkData.blocklist as string[]) ?? [],
          };
          checks[name] = c;
        } else if ("min_length" in checkData) {
          const c: GLCMinimumSubstanceConfig = {
            enabled,
            min_length: (checkData.min_length as number) ?? 20,
          };
          checks[name] = c;
        } else {
          checks[name] = { enabled };
        }
      }
    }

    let judge: JudgeConfig | null = null;
    const judgeData = reasoningData.judge as Record<string, unknown> | undefined;
    if (judgeData && typeof judgeData === "object") {
      judge = {
        default_provider: (judgeData.default_provider as string) ?? null,
        default_model: (judgeData.default_model as string) ?? null,
        cross_provider: Boolean(judgeData.cross_provider ?? false),
      };
    }

    reasoning = {
      require_justification_for: (reasoningData.require_justification_for as string[]) ?? ["must_escalate", "cannot_execute"],
      on_missing_justification: (reasoningData.on_missing_justification as string) ?? "block",
      on_check_error: (reasoningData.on_check_error as string) ?? "block",
      on_api_error: (reasoningData.on_api_error as string) ?? "block",
      checks,
      judge,
      evaluate_before_escalation: Boolean(reasoningData.evaluate_before_escalation ?? true),
      auto_deny_on_reasoning_failure: Boolean(reasoningData.auto_deny_on_reasoning_failure ?? false),
    };
  }

  const constitution: Constitution = {
    schema_version: schemaVersion,
    identity,
    provenance,
    boundaries,
    trust_tiers: trustTiers,
    halt_conditions: haltConditions,
    invariants,
    policy_hash: (data.policy_hash as string) ?? null,
    authority_boundaries: authorityBoundaries,
    cli_permissions: cliPermissions,
    api_permissions: apiPermissions,
    trusted_sources: trustedSources,
    composition,
    version,
    reasoning,
  };
  // Embedded approval chain, verbatim (validated above). Only set when present.
  if ("approval" in data) {
    constitution.approval = structuredClone(data.approval as Record<string, unknown> | null);
  }
  return constitution;
}

// ── Loading ──────────────────────────────────────────────────────────

/**
 * Load a constitution from a YAML file.
 * Parses, validates, and returns the structured Constitution object.
 */
export function loadConstitution(path: string): Constitution {
  const content = readFileSync(path, "utf-8");
  const data = yaml.load(content) as Record<string, unknown>;
  return parseConstitution(data);
}

// ── Content hash ─────────────────────────────────────────────────────

/**
 * Compute the content hash of a constitution YAML file.
 * This is `hash_text(file_content)` per the Python fixture generator.
 */
export function computeFileContentHash(path: string): string {
  const content = readFileSync(path, "utf-8");
  return hashContent(content, 64);
}

// ── Signature verification ───────────────────────────────────────────

// Verbatim v1 form — DO NOT MODIFY. The v1 byte contract is frozen.
function _constitutionToSignableDictV1(c: Constitution): Record<string, unknown> {
  const provDict: Record<string, unknown> = {
    authored_by: c.provenance.authored_by,
    approved_by: c.provenance.approved_by,
    approval_date: c.provenance.approval_date,
    approval_method: c.provenance.approval_method,
    change_history: c.provenance.change_history,
  };

  if (c.provenance.signature) {
    provDict.signature = {
      value: "",  // excluded from signing
      key_id: c.provenance.signature.key_id,
      signed_by: c.provenance.signature.signed_by,
      signed_at: c.provenance.signature.signed_at,
      scheme: c.provenance.signature.scheme,
    };
  } else {
    provDict.signature = null;
  }

  // Identity dict — flatten extensions to top level (matches Python _identity_dict)
  const identityDict: Record<string, unknown> = {
    agent_name: c.identity.agent_name,
    domain: c.identity.domain,
    description: c.identity.description,
  };
  if (c.identity.extensions) {
    for (const [k, v] of Object.entries(c.identity.extensions)) {
      if (!isDangerousKey(k)) identityDict[k] = v;
    }
  }

  const result: Record<string, unknown> = {
    schema_version: c.schema_version,
    identity: identityDict,
    provenance: provDict,
    boundaries: c.boundaries.map((b) => ({ ...b })),
    trust_tiers: { ...c.trust_tiers },
    halt_conditions: c.halt_conditions.map((h) => ({ ...h })),
    invariants: c.invariants.map((inv) => ({
      id: inv.id,
      rule: inv.rule,
      enforcement: inv.enforcement,
      check: inv.check,
    })),
    policy_hash: c.policy_hash,
  };

  if (c.authority_boundaries) {
    const ab: Record<string, unknown> = {
      cannot_execute: c.authority_boundaries.cannot_execute,
      // SAN-490: emit null explicitly for absent optional sub-fields to match
      // Python's asdict-include-null canonicalization. See spec/fixtures/
      // constitution-signable-vectors.json for the byte-equal contract.
      must_escalate: c.authority_boundaries.must_escalate.map((r) => {
        const rule: Record<string, unknown> = { condition: r.condition };
        if (r.target) {
          rule.target = {
            type: r.target.type,
            url: r.target.url ?? null,
            handler: r.target.handler ?? null,
          };
        } else {
          rule.target = null;
        }
        return rule;
      }),
      can_execute: c.authority_boundaries.can_execute,
      default_escalation: c.authority_boundaries.default_escalation,
    };
    if (c.authority_boundaries.escalation_visibility && c.authority_boundaries.escalation_visibility !== "visible") {
      ab.escalation_visibility = c.authority_boundaries.escalation_visibility;
    }
    if (c.authority_boundaries.anomaly_tracking?.cli || c.authority_boundaries.anomaly_tracking?.http) {
      const at: Record<string, boolean> = {};
      if (c.authority_boundaries.anomaly_tracking.cli) at.cli = true;
      if (c.authority_boundaries.anomaly_tracking.http) at.http = true;
      ab.anomaly_tracking = at;
    }
    result.authority_boundaries = ab;
    result.escalation_targets = {
      default: c.authority_boundaries.default_escalation,
    };
  }
  if (c.composition && c.composition.escalation_visibility && c.composition.escalation_visibility !== "visible") {
    result.composition = { escalation_visibility: c.composition.escalation_visibility };
  }

  if (c.cli_permissions) {
    result.cli_permissions = {
      mode: c.cli_permissions.mode,
      justification_required: c.cli_permissions.justification_required,
      commands: c.cli_permissions.commands.map((cmd) => {
        const plain: Record<string, unknown> = {
          id: cmd.id,
          binary: cmd.binary,
          authority: cmd.authority,
        };
        if (cmd.argv_pattern !== undefined) plain.argv_pattern = cmd.argv_pattern;
        if (cmd.description !== undefined) plain.description = cmd.description;
        if (cmd.escalation_target !== undefined) plain.escalation_target = cmd.escalation_target;
        return plain;
      }),
      invariants: c.cli_permissions.invariants.map((inv) => {
        const plain: Record<string, unknown> = {
          id: inv.id,
          description: inv.description,
          verdict: inv.verdict,
        };
        if (inv.pattern !== undefined) plain.pattern = inv.pattern;
        if (inv.condition !== undefined) plain.condition = inv.condition;
        return plain;
      }),
    };
  }

  if (c.api_permissions) {
    result.api_permissions = {
      mode: c.api_permissions.mode,
      justification_required: c.api_permissions.justification_required,
      endpoints: c.api_permissions.endpoints.map((ep) => {
        const plain: Record<string, unknown> = {
          id: ep.id,
          url_pattern: ep.url_pattern,
          authority: ep.authority,
        };
        if (ep.methods !== undefined) plain.methods = ep.methods;
        if (ep.description !== undefined) plain.description = ep.description;
        if (ep.escalation_target !== undefined) plain.escalation_target = ep.escalation_target;
        return plain;
      }),
      invariants: c.api_permissions.invariants.map((inv) => {
        const plain: Record<string, unknown> = {
          id: inv.id,
          description: inv.description,
          verdict: inv.verdict,
        };
        if (inv.pattern !== undefined) plain.pattern = inv.pattern;
        return plain;
      }),
    };
  }

  if (c.trusted_sources) {
    result.trusted_sources = { ...c.trusted_sources };
  }

  return result;
}

// Unnumbered → numbered check key mapping (mirrors Python's _UNNUMBERED_TO_NUMBERED)
const _UNNUMBERED_TO_NUMBERED: Record<string, string> = {
  glc_minimum_substance: "glc_002_minimum_substance",
  glc_no_parroting: "glc_003_no_parroting",
  glc_llm_coherence: "glc_005_llm_coherence",
};

// Serialize ReasoningConfig (mirrors Python's _reasoning_config_to_dict).
// forSigning=true converts glc_005 score_threshold to integer basis points for
// deterministic canonical JSON; forSigning=false keeps authored file units
// (float in [0,1]) so the persisted YAML reloads to the same policy.
function _reasoningConfigToDict(reasoning: ReasoningConfig, forSigning: boolean): Record<string, unknown> {
  const checksDict: Record<string, Record<string, unknown>> = {};
  for (const [name, check] of Object.entries(reasoning.checks)) {
    const canonical = _UNNUMBERED_TO_NUMBERED[name] ?? name;
    const d: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(check)) {
      d[k] = v;
    }
    if (forSigning && canonical === "glc_005_llm_coherence" && "score_threshold" in check) {
      // Convert float to basis points for deterministic canonical JSON (mirrors Python for_signing=True)
      d["score_threshold"] = Math.round((check as GLCLLMCoherenceConfig).score_threshold * 10000);
    }
    checksDict[name] = d;
  }

  const d: Record<string, unknown> = {
    require_justification_for: reasoning.require_justification_for,
    on_missing_justification: reasoning.on_missing_justification,
    on_check_error: reasoning.on_check_error,
    on_api_error: reasoning.on_api_error,
    checks: checksDict,
    evaluate_before_escalation: reasoning.evaluate_before_escalation,
    auto_deny_on_reasoning_failure: reasoning.auto_deny_on_reasoning_failure,
  };

  if (reasoning.judge != null) {
    d["judge"] = {
      default_provider: reasoning.judge.default_provider,
      default_model: reasoning.judge.default_model,
      cross_provider: reasoning.judge.cross_provider,
    };
  }

  return d;
}

// v2 canonical form — mirrors spec/tools/generate_signable_vectors_v2.py:build_v2_signable_dict byte-for-byte
function _constitutionToSignableDictV2(c: Constitution): Record<string, unknown> {
  const provDict: Record<string, unknown> = {
    authored_by: c.provenance.authored_by,
    approved_by: c.provenance.approved_by,
    approval_date: c.provenance.approval_date,
    approval_method: c.provenance.approval_method,
    change_history: c.provenance.change_history,
  };

  if (c.provenance.signature != null) {
    provDict.signature = {
      value: "",
      key_id: c.provenance.signature.key_id,
      signed_by: c.provenance.signature.signed_by,
      signed_at: c.provenance.signature.signed_at,
      scheme: c.provenance.signature.scheme,
    };
  } else {
    provDict.signature = null;
  }

  const identityDict: Record<string, unknown> = {
    agent_name: c.identity.agent_name,
    domain: c.identity.domain,
    description: c.identity.description,
  };
  if (c.identity.extensions) {
    for (const [k, v] of Object.entries(c.identity.extensions)) {
      if (!isDangerousKey(k)) identityDict[k] = v;
    }
  }
  // Python carries an authored identity_claims key in _identity_dict whenever
  // it is present — an explicit [] or null included, as the original extension
  // value — so v2 binds field presence, not just non-empty lists. Claims are
  // bound exactly as persisted (wire structure, provider signature included),
  // so nothing about a claim can change without breaking the author signature.
  // Constitutions without the key (all v2 vectors) are byte-unchanged.
  if (c.identity.identity_claims !== undefined) {
    identityDict.identity_claims = structuredClone(c.identity.identity_claims);
  }
  // The embedded `approval` chain is deliberately never emitted here: approval
  // evidence is not an author field.

  const result: Record<string, unknown> = {
    schema_version: c.schema_version,
    identity: identityDict,
    provenance: provDict,
    boundaries: c.boundaries.map((b) => ({ ...b })),
    trust_tiers: { ...c.trust_tiers },
    halt_conditions: c.halt_conditions.map((h) => ({ ...h })),
    invariants: c.invariants.map((inv) => ({
      id: inv.id,
      rule: inv.rule,
      enforcement: inv.enforcement,
      check: inv.check,
    })),
    policy_hash: c.policy_hash,
  };

  if (c.authority_boundaries != null) {
    const ab: Record<string, unknown> = {
      cannot_execute: c.authority_boundaries.cannot_execute,
      must_escalate: c.authority_boundaries.must_escalate.map((r) => {
        if (r.target == null) {
          return { condition: r.condition, target: null };
        }
        return {
          condition: r.condition,
          target: {
            type: r.target.type,
            url: r.target.url ?? null,
            handler: r.target.handler ?? null,
          },
        };
      }),
      can_execute: c.authority_boundaries.can_execute,
      default_escalation: c.authority_boundaries.default_escalation,
    };
    if (c.authority_boundaries.escalation_visibility !== "visible") {
      ab.escalation_visibility = c.authority_boundaries.escalation_visibility;
    }
    if (c.authority_boundaries.anomaly_tracking?.cli || c.authority_boundaries.anomaly_tracking?.http) {
      const at: Record<string, boolean> = {};
      if (c.authority_boundaries.anomaly_tracking.cli) at.cli = true;
      if (c.authority_boundaries.anomaly_tracking.http) at.http = true;
      ab.anomaly_tracking = at;
    }
    result.authority_boundaries = ab;
    result.escalation_targets = { default: c.authority_boundaries.default_escalation };
  }

  // v2: composition emitted whenever present, even at default escalation_visibility
  if (c.composition != null) {
    result.composition = { escalation_visibility: c.composition.escalation_visibility ?? "visible" };
  }

  if (c.cli_permissions != null) {
    result.cli_permissions = {
      mode: c.cli_permissions.mode,
      justification_required: c.cli_permissions.justification_required,
      inspect_scripts: c.cli_permissions.inspect_scripts ?? false,
      commands: c.cli_permissions.commands.map((cmd) => ({
        id: cmd.id,
        binary: cmd.binary,
        authority: cmd.authority,
        argv_pattern: cmd.argv_pattern ?? "*",
        description: cmd.description ?? "",
        escalation_target: cmd.escalation_target ?? null,
      })),
      invariants: c.cli_permissions.invariants.map((inv) => ({
        id: inv.id,
        description: inv.description,
        verdict: inv.verdict,
        pattern: inv.pattern ?? null,
        condition: inv.condition ?? null,
      })),
    };
  }

  if (c.api_permissions != null) {
    result.api_permissions = {
      mode: c.api_permissions.mode,
      justification_required: c.api_permissions.justification_required,
      endpoints: c.api_permissions.endpoints.map((ep) => ({
        id: ep.id,
        url_pattern: ep.url_pattern,
        authority: ep.authority,
        methods: ep.methods ?? ["*"],
        description: ep.description ?? "",
        escalation_target: ep.escalation_target ?? null,
      })),
      invariants: c.api_permissions.invariants.map((inv) => ({
        id: inv.id,
        description: inv.description,
        verdict: inv.verdict,
        pattern: inv.pattern ?? null,
      })),
    };
  }

  if (c.trusted_sources != null) {
    result.trusted_sources = { ...c.trusted_sources };
  }

  // v2: version emitted when non-default
  if (c.version != null && c.version !== "1.0") {
    result.version = c.version;
  }

  // v2: reasoning emitted when present
  if (c.reasoning != null) {
    result.reasoning = _reasoningConfigToDict(c.reasoning, true);
  }

  return result;
}

/** Parse signing version from a scheme string. Throws on unrecognized or malformed input. */
function _parseSigningVersion(scheme: string): number {
  const PREFIX = "constitution_sig_v";
  if (!scheme.startsWith(PREFIX)) {
    throw new Error(`Unrecognized signature scheme: ${scheme}`);
  }
  const suffix = scheme.slice(PREFIX.length);
  const n = Number(suffix);
  if (!Number.isInteger(n) || n < 1) {
    throw new Error(`Malformed signature scheme version: ${scheme}`);
  }
  return n;
}

/**
 * List authored controls present on `c` that the frozen v1 signable form does
 * not bind, using the same default normalization as the loader and the v1/v2
 * signable forms:
 *   - reasoning: any reasoning block (v1 never emits it)
 *   - cli_permissions.inspect_scripts: only when enabled (false/absent is the
 *     loader default and behaves identically)
 *   - version: only when non-default (the loader defaults it to "1.0")
 *   - composition: an explicit block at the default ("visible") escalation
 *     visibility. The block is authored policy (v2 signs its presence) but v1
 *     emits composition only when non-default ("suppressed"), which v1 binds.
 *   - identity.identity_claims: a non-empty claim list (the TS v1 form never
 *     emitted claims; v2 binds them as part of identity). Python's v1 form
 *     does carry them, so verifyConstitutionSignature accepts such a v1
 *     signature only when it cryptographically covers the claims as persisted.
 *
 * The embedded `approval` chain is not listed: it is approver evidence, not
 * author policy, and neither form signs it.
 *
 * Empty for policy the v1 form fully represents (e.g. historical v1 fixtures).
 */
export function listV1UnboundControls(c: Constitution): string[] {
  const unbound: string[] = [];
  const claims = c.identity.identity_claims;
  if (Array.isArray(claims) && claims.length > 0) unbound.push("identity.identity_claims");
  if (c.reasoning != null) unbound.push("reasoning");
  // Exact complement of the v1 emit condition: any present block v1 leaves out.
  const ev = c.composition?.escalation_visibility;
  if (c.composition != null && !(ev && ev !== "visible")) {
    unbound.push("composition");
  }
  if (c.cli_permissions != null && c.cli_permissions.inspect_scripts) {
    unbound.push("cli_permissions.inspect_scripts");
  }
  if (c.version != null && c.version !== "1.0") unbound.push("version");
  return unbound;
}

/**
 * Build the signable dict for a constitution.
 *
 * signingVersion=1 dispatches to the frozen v1 form (legacy verification).
 * signingVersion=2 (default) dispatches to the v2 unified canonical form (SAN-492).
 */
export function constitutionToSignableDict(c: Constitution, signingVersion: number = 2): Record<string, unknown> {
  if (signingVersion === 1) return _constitutionToSignableDictV1(c);
  if (signingVersion === 2) return _constitutionToSignableDictV2(c);
  throw new Error(`Unsupported signing_version: ${signingVersion}`);
}

/**
 * Compute the canonical signable JSON string for a Constitution.
 *
 * signingVersion defaults to 2 (v2 unified canonical form, SAN-492).
 * Pass signingVersion=1 to reproduce the frozen v1 byte sequence.
 */
export function computeCanonicalSignableJson(constitution: Constitution, signingVersion: number = 2): string {
  const signableDict = constitutionToSignableDict(constitution, signingVersion);
  const sanitized = sanitizeForSigning(signableDict);
  return canonicalize(sanitized);
}

// ── Protocol policy hash ─────────────────────────────────────────────

/** v2 signable fields that make up the protocol policy core (spec §5.3 "policy_hash scope"). */
const POLICY_CORE_FIELDS = [
  "identity",
  "boundaries",
  "trust_tiers",
  "halt_conditions",
  "invariants",
  "authority_boundaries",
  "trusted_sources",
  "reasoning",
] as const;

/**
 * Compute the protocol policy_hash of a constitution (Python
 * `compute_constitution_hash`).
 *
 * Per spec §5.3, policy_hash covers a subset of the v2 signable fields:
 * identity, boundaries, trust_tiers, halt_conditions, invariants,
 * [authority_boundaries], [trusted_sources], [reasoning]. It does NOT cover
 * provenance (including all signature metadata), schema_version,
 * escalation_targets, cli_permissions, api_permissions, composition, version,
 * or the stored policy_hash itself, so the result depends only on the policy
 * content and is stable across re-signing, key rotation and signing version.
 *
 * Like Python, the projection is order-independent for authored lists:
 * boundaries, halt_conditions and invariants are sorted by `id`, and each of
 * trust_tiers.autonomous / requires_approval / prohibited is sorted by string.
 * Ordering is by Unicode code point (Python `str` ordering), and the sort is
 * stable. This applies to the hash projection only; v1/v2 signature material
 * keeps the authored array order.
 *
 * Returns the 64-hex SHA-256 of the canonical JSON of that subset.
 */
export function computeConstitutionHash(constitution: Constitution): string {
  const v2 = _constitutionToSignableDictV2(constitution);
  const core: Record<string, unknown> = {};
  for (const field of POLICY_CORE_FIELDS) {
    if (field in v2) core[field] = v2[field];
  }

  const byId = (items: unknown): unknown[] =>
    [...(items as Array<Record<string, unknown>>)].sort((a, b) =>
      _comparePythonStr(String(a.id), String(b.id)),
    );
  const byValue = (items: unknown): unknown[] =>
    [...((items ?? []) as unknown[])].sort((a, b) => _comparePythonStr(String(a), String(b)));

  core.boundaries = byId(core.boundaries);
  core.halt_conditions = byId(core.halt_conditions);
  core.invariants = byId(core.invariants);
  const tiers = core.trust_tiers as Record<string, unknown>;
  core.trust_tiers = {
    ...tiers,
    autonomous: byValue(tiers.autonomous),
    requires_approval: byValue(tiers.requires_approval),
    prohibited: byValue(tiers.prohibited),
  };

  return hashObj(core);
}

/**
 * Compare strings by Unicode code point, as Python's `str` ordering does.
 * (JS `<` and the default sort compare UTF-16 code units, which order
 * supplementary-plane characters before U+E000..U+FFFF.)
 */
function _comparePythonStr(a: string, b: string): number {
  const ia = a[Symbol.iterator]();
  const ib = b[Symbol.iterator]();
  for (;;) {
    const x = ia.next();
    const y = ib.next();
    if (x.done) return y.done ? 0 : -1;
    if (y.done) return 1;
    const cx = x.value.codePointAt(0)!;
    const cy = y.value.codePointAt(0)!;
    if (cx !== cy) return cx - cy;
  }
}

/**
 * The hash earlier releases of this SDK stored as policy_hash: SHA-256 of the
 * sanitized signable dict at the signature's own signing version, with the
 * signature block attached (value blanked) and policy_hash set to whatever the
 * input carried before signing (`prior`).
 */
function _legacySignableHash(c: Constitution, signingVersion: number, prior: string | null): string {
  return hashObj(constitutionToSignableDict({ ...c, policy_hash: prior }, signingVersion));
}

/**
 * Scope of a stored policy_hash that historical releases of this SDK wrote.
 *
 * `prior_policy_hash` records what the document carried when it was signed:
 * "none" (first signing) or "core" (re-signing a document whose stored hash
 * was the protocol core hash of the same content, e.g. Python-signed).
 */
export interface LegacyPolicyHashScope {
  scope: "ts_signable_form";
  signing_version: number;
  prior_policy_hash: "none" | "core";
}

export type ConstitutionPolicyHashStatus =
  /** Stored hash equals the protocol policy core hash of the content. */
  | "core"
  /**
   * Stored hash is a historical TypeScript SDK hash over the signable form
   * (it covers signature metadata and is NOT the cross-SDK protocol hash).
   * Only reported when the Ed25519 signature verifies under the supplied key.
   */
  | "legacy_ts_signable"
  /** No policy_hash stored. */
  | "missing"
  /** Neither the core hash nor a cryptographically verified legacy form. */
  | "unrecognized";

export interface ConstitutionPolicyHashInspection {
  status: ConstitutionPolicyHashStatus;
  stored_policy_hash: string | null;
  /** Protocol policy core hash recomputed from the content. */
  core_policy_hash: string;
  /** Raw Ed25519 result (scheme dispatch + v1 unbound-control guard), before the policy_hash check. */
  signature_verified: boolean;
  /** Present only when status is "legacy_ts_signable". */
  legacy: LegacyPolicyHashScope | null;
}

/**
 * Ed25519 verification of the signable bytes only. Returns the signing version
 * on success, or null. Does not check policy_hash against the content.
 */
function _verifiedSigningVersion(constitution: Constitution, publicKey: KeyObject): number | null {
  const sig = constitution.provenance.signature;
  if (!sig?.value || !isEd25519Key(publicKey) || sig.key_id !== getKeyId(publicKey)) return null;
  try {
    const version = _parseSigningVersion(sig.scheme);
    const candidates = version === 1
      ? _v1SignableCandidates(constitution)
      : [constitutionToSignableDict(constitution, version)];
    const value = sig.value;
    for (const dict of candidates) {
      const data = Buffer.from(canonicalize(sanitizeForSigning(dict)), "utf-8");
      if (verify(data, value, publicKey)) return version;
    }
  } catch {
    // Malformed or unsupported signing material cannot authenticate a revision.
  }
  return null;
}

/**
 * Classify the stored policy_hash. `verifiedVersion` must come from a
 * successful Ed25519 verification, or be null; legacy forms are only
 * recognized for cryptographically verified documents.
 */
function _classifyPolicyHash(
  c: Constitution,
  verifiedVersion: number | null,
): { status: ConstitutionPolicyHashStatus; core: string; legacy: LegacyPolicyHashScope | null } {
  const core = computeConstitutionHash(c);
  const stored = c.policy_hash;
  if (!stored) return { status: "missing", core, legacy: null };
  if (stored === core) return { status: "core", core, legacy: null };
  if (verifiedVersion !== null) {
    const priors: Array<[LegacyPolicyHashScope["prior_policy_hash"], string | null]> = [
      ["none", null],
      ["core", core],
    ];
    for (const [label, prior] of priors) {
      if (_legacySignableHash(c, verifiedVersion, prior) === stored) {
        return {
          status: "legacy_ts_signable",
          core,
          legacy: { scope: "ts_signable_form", signing_version: verifiedVersion, prior_policy_hash: label },
        };
      }
    }
  }
  return { status: "unrecognized", core, legacy: null };
}

/**
 * Report how a constitution's stored policy_hash relates to its content.
 *
 * - "core": the protocol policy hash (matches Python and receipts produced by
 *   either SDK for this content).
 * - "legacy_ts_signable": a hash written by an earlier release of this SDK over
 *   the whole signable form, including signature metadata. It identifies only
 *   this exact signed document, is not the cross-SDK protocol hash, and is
 *   reported only when the signature verifies under `publicKey`. Re-sign with
 *   signConstitution to migrate to the core hash.
 * - "missing" / "unrecognized": no hash, or a hash that is neither of the
 *   above (including legacy-shaped hashes without a valid signature).
 *
 * Limit: a legacy hash is recognized only if the document carried no
 * policy_hash, or the core hash of the same content, when it was signed. A
 * document re-signed by an earlier release while carrying a previous legacy
 * hash cannot be reproduced (that prior value is not stored anywhere) and is
 * reported "unrecognized"; verifyConstitutionSignature fails closed for it.
 */
export function inspectConstitutionPolicyHash(
  constitution: Constitution,
  publicKey: KeyObject,
): ConstitutionPolicyHashInspection {
  const verifiedVersion = _verifiedSigningVersion(constitution, publicKey);
  const { status, core, legacy } = _classifyPolicyHash(constitution, verifiedVersion);
  return {
    status,
    stored_policy_hash: constitution.policy_hash ?? null,
    core_policy_hash: core,
    signature_verified: verifiedVersion !== null,
    legacy,
  };
}

/**
 * Verify a constitution's Ed25519 signature.
 *
 * Reads signature.scheme and dispatches to the matching signing version.
 * Unrecognized, malformed, or unsupported schemes return false (preserving
 * the boolean return contract for callers).
 *
 * Returns false for unsigned constitutions.
 *
 * A constitution_sig_v1 signature is trusted only for policy the frozen v1
 * form fully binds. If the constitution also carries controls v1 omits (see
 * listV1UnboundControls), those rules are unsigned — the Ed25519 check alone
 * would still pass — so verification returns false. Historical v1-only
 * constitutions are unaffected.
 *
 * The one exception is identity.identity_claims. Python's v1 form flattens
 * the authored claims into identity (via _identity_dict), so a Python v1
 * signature can authenticate them. That form is indistinguishable from an
 * injection by inspection alone, so it is recognized only by the
 * cryptographic check: when claims are authored, the signature must verify
 * over the frozen v1 bytes plus identity.identity_claims exactly as
 * persisted. A non-empty claim list is never accepted under the frozen
 * claim-free bytes (that would mean the claims are unsigned).
 *
 * A stored policy_hash must also match the content: either the protocol core
 * hash (computeConstitutionHash) or a historical TS signable-form hash that
 * this signature authenticates (see inspectConstitutionPolicyHash). Any other
 * stored hash returns false even when the Ed25519 check passes, so receipts
 * are never bound to a hash that does not describe the signed policy.
 */
export function verifyConstitutionSignature(
  constitution: Constitution,
  publicKey: KeyObject,
): boolean {
  const version = _verifiedSigningVersion(constitution, publicKey);
  if (version === null) return false;
  return _classifyPolicyHash(constitution, version).status !== "unrecognized";
}

/**
 * The v1 signable forms a constitution_sig_v1 signature may legitimately
 * cover (empty when v1 cannot be trusted at all):
 *   - the frozen TS v1 form, unless a non-empty claim list is authored;
 *   - Python's v1 form (frozen form + identity.identity_claims as persisted)
 *     whenever the identity_claims key is authored.
 * Every other control v1 omits still makes the signature untrusted.
 */
function _v1SignableCandidates(c: Constitution): Record<string, unknown>[] {
  const unbound = listV1UnboundControls(c);
  if (unbound.some((u) => u !== "identity.identity_claims")) return [];
  const candidates: Record<string, unknown>[] = [];
  if (unbound.length === 0) candidates.push(_constitutionToSignableDictV1(c));
  if (c.identity.identity_claims !== undefined) {
    const withClaims = _constitutionToSignableDictV1(c);
    (withClaims.identity as Record<string, unknown>).identity_claims = structuredClone(c.identity.identity_claims);
    candidates.push(withClaims);
  }
  return candidates;
}

// ── Constitution signing ─────────────────────────────────────────────

/**
 * Describe embedded approval evidence that a new author signature would
 * silently invalidate, or null when the `approval` block can be retained.
 *
 * Which revision a record approves cannot be decided from policy_hash: a
 * Python exact-revision approval's `content_hash` covers the full signed
 * document (author signature included), so it differs from the narrow
 * policy_hash yet is invalidated by any re-sign; and histories chain to that
 * same evidence. Any real record therefore blocks signing, whether or not the
 * new policy_hash would be stable. Only an absent/null block, or one with no
 * records and no other populated fields, is carried through.
 */
function _unretainableEmbeddedApproval(c: Constitution): string | null {
  const approval = c.approval;
  if (approval === undefined || approval === null) return null;
  if (!isPlainRecord(approval)) return "a non-object `approval` value";
  const records = approval.records;
  if (Array.isArray(records)) {
    if (records.length > 0) return `${records.length} approval record(s)`;
  } else if (records !== undefined && records !== null) {
    return "a malformed `approval.records` value";
  }
  const populated = Object.keys(approval).filter((k) => k !== "records" && approval[k] != null);
  if (populated.length > 0) return `populated approval field(s) ${populated.join(", ")}`;
  return null;
}

/**
 * Compute policy_hash and add Ed25519 signature to a constitution.
 *
 * policy_hash is the protocol policy core hash (computeConstitutionHash), so
 * re-signing the same policy yields the same policy_hash regardless of signer,
 * key, time, signing version or any stale policy_hash on the input.
 *
 * signingVersion defaults to 2 (SAN-492). Pass signingVersion=1 only to
 * re-sign legacy constitutions under the v1 canonical form. v1 signing throws
 * if the constitution carries authored controls the frozen v1 form omits
 * (see listV1UnboundControls), since the signature could not bind them.
 *
 * identity.identity_claims is carried into the result verbatim and bound by
 * the v2 signature (field presence included).
 *
 * Signing refuses (throws before anything is computed or signed, so callers
 * such as `sanna sign` write nothing) whenever the constitution embeds real
 * approval evidence — any approval record, exact-revision or history — since
 * a new author signature would silently invalidate it (see
 * _unretainableEmbeddedApproval). To proceed deliberately, remove or archive
 * the embedded `approval` block, sign, and obtain a fresh approval for the new
 * revision. An absent, null or record-free `approval` block is carried through.
 *
 * Returns a new constitution object with provenance.signature populated.
 */
export function signConstitution(
  constitution: Constitution,
  privateKey: KeyObject,
  signedBy: string,
  signingVersion: number = 2,
): Constitution {
  // Refuse non-Ed25519 keys before deriving a key_id or stamping a scheme.
  assertEd25519Key(privateKey, "private", "Constitution signing key");
  const embeddedApproval = _unretainableEmbeddedApproval(constitution);
  if (embeddedApproval !== null) {
    throw new Error(
      `Refusing to re-sign: the constitution embeds ${embeddedApproval}. Approval records bind the ` +
        "exact signed revision, so a new signature would silently invalidate that approval evidence. " +
        "Remove or archive the embedded `approval` block explicitly, sign, then obtain a fresh approval " +
        "for the new revision.",
    );
  }

  if (signingVersion === 1) {
    const unbound = listV1UnboundControls(constitution);
    if (unbound.length > 0) {
      throw new Error(
        `constitution_sig_v1 cannot bind authored controls its frozen form omits: ` +
          `${unbound.join(", ")}. Sign with signing version 2 instead.`,
      );
    }
  }

  const keyId = getKeyId(privateKey);

  const sigBlock: ConstitutionSignature = {
    value: "",
    key_id: keyId,
    signed_by: signedBy,
    signed_at: new Date().toISOString(),
    scheme: "constitution_sig_v" + signingVersion,
  };

  const signed: Constitution = structuredClone(constitution);
  signed.provenance = { ...signed.provenance, signature: sigBlock };

  // Protocol policy hash: content only, independent of the signature block,
  // signing version and any policy_hash the input already carried.
  signed.policy_hash = computeConstitutionHash(signed);

  // Sign the signable dict, which binds that policy_hash.
  const signableDict = constitutionToSignableDict(signed, signingVersion);
  const sanitized = sanitizeForSigning(signableDict);
  const canonical = canonicalize(sanitized);
  const data = Buffer.from(canonical, "utf-8");
  const signatureB64 = sign(data, privateKey);

  signed.provenance.signature!.value = signatureB64;

  return signed;
}

/**
 * Build the persisted (YAML) form of a constitution. NOT a signing form —
 * never canonicalize or sign this dict.
 *
 * Starts from the frozen v1 signable shape, which is the historical save output
 * and keeps unauthored optional CLI/API fields absent rather than null (so v1
 * signatures still verify after reload). It then adds the authored fields the
 * v1 form omits, so policy covered by a v2 signature survives
 * save → reload → verify and no authored rule is silently dropped (a v1
 * signature never covers these; verifyConstitutionSignature rejects v1
 * signatures alongside them rather than losing them on save):
 *   - cli_permissions.inspect_scripts
 *   - composition whenever present, including the default escalation_visibility
 *     (v2 signs presence of the block itself)
 *   - version when non-default (the loader defaults it to "1.0")
 *   - reasoning, with thresholds in authored file units (not basis points)
 *   - identity.identity_claims, verbatim (including provider signatures)
 *   - the top-level embedded `approval` chain, verbatim (all records/history)
 * Neither v1 nor v2 canonicalization, nor policy_hash, is affected.
 */
function _constitutionToPersistedDict(c: Constitution): Record<string, unknown> {
  const dict = _constitutionToSignableDictV1(c);

  if (c.identity.identity_claims !== undefined) {
    (dict.identity as Record<string, unknown>).identity_claims = structuredClone(c.identity.identity_claims);
  }

  // Restore actual signature value (_constitutionToSignableDictV1 blanks it)
  if (c.provenance.signature?.value) {
    const prov = dict.provenance as Record<string, unknown>;
    const sig = prov.signature as Record<string, unknown>;
    sig.value = c.provenance.signature.value;
  }

  if (c.cli_permissions != null && c.cli_permissions.inspect_scripts !== undefined) {
    const v1Cli = dict.cli_permissions as Record<string, unknown>;
    dict.cli_permissions = {
      mode: v1Cli.mode,
      justification_required: v1Cli.justification_required,
      inspect_scripts: c.cli_permissions.inspect_scripts,
      commands: v1Cli.commands,
      invariants: v1Cli.invariants,
    };
  }

  // v1 already emits a non-default composition in place; append the default one.
  if (c.composition != null && !("composition" in dict)) {
    dict.composition = { escalation_visibility: c.composition.escalation_visibility ?? "visible" };
  }

  if (c.version != null && c.version !== "1.0") {
    dict.version = c.version;
  }

  // js-yaml 4 omits undefined mapping values natively; nested values are kept as-is.
  if (c.reasoning != null) {
    dict.reasoning = _reasoningConfigToDict(c.reasoning, false);
  }

  if (c.approval !== undefined) {
    dict.approval = structuredClone(c.approval);
  }

  return dict;
}

/**
 * Serialize a constitution to YAML and write to a file.
 *
 * The persisted form preserves all supported authored policy regardless of
 * signature scheme; see _constitutionToPersistedDict.
 */
export function saveConstitution(constitution: Constitution, path: string): void {
  const dir = dirname(path);
  if (dir) mkdirSync(dir, { recursive: true });

  const dict = _constitutionToPersistedDict(constitution);

  // Use sanna_constitution instead of schema_version at top level
  const output: Record<string, unknown> = { sanna_constitution: dict.schema_version };
  for (const [k, v] of Object.entries(dict)) {
    if (k !== "schema_version") output[k] = v;
  }

  const yamlStr = yaml.dump(output, {
    lineWidth: -1,
    noRefs: true,
    quotingType: "'",
    forceQuotes: false,
  });

  writeFileSync(path, yamlStr, "utf-8");
}
