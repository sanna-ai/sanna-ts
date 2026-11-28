/**
 * Child process interceptor — patches Node.js child_process module to enforce
 * CLI governance via constitution-based authority evaluation.
 *
 * Mirrors Python Deliverable 2 (patch_subprocess). Same enforcement logic,
 * same hash computation, same receipt fields, same anti-enumeration.
 */

import { createRequire } from "node:module";
import * as path from "node:path";
import type { ChildProcess, SpawnSyncReturns } from "node:child_process";
import { randomUUID, createPrivateKey } from "node:crypto";

import type { ReceiptSink, Constitution, Receipt } from "../types.js";
import { hashObj, hashContent, EMPTY_HASH } from "../hashing.js";
import { generateReceipt, signReceipt } from "../receipt.js";
import { generateManifest, getSuppressedPatterns } from "../manifest.js";
import { evaluateCliAuthority, checkCliInvariants } from "./cli-authority.js";
import { redactAttemptedField } from "../anomaly.js";
import { applyRedaction } from "../redaction.js";
import type { RedactionConfig } from "../redaction.js";

// ── Types ────────────────────────────────────────────────────────────

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- pass-through monkeypatch type: .apply() must preserve the original API's return typing, as Function did (SAN-519)
type AnyFn = (...args: any[]) => any;

export interface PatchOptions {
  constitutionPath: string;
  sink: ReceiptSink;
  agentId: string;
  mode?: "enforce" | "audit" | "passthrough";
  signingKey?: Buffer;
  contentMode?: "full" | "redacted" | "hashes_only";
  workflowId?: string;
  parentFingerprint?: string;
  redactionConfig?: RedactionConfig;
}

interface InterceptorState {
  active: boolean;
  originals: Record<string, AnyFn>;
  constitution: Constitution | null;
  sink: ReceiptSink | null;
  options: PatchOptions | null;
  inIntercept: boolean;
  manifestFullFingerprint: string | null;
  suppressedPatterns: Set<string>;
}

// ── State ────────────────────────────────────────────────────────────

const _state: InterceptorState = {
  active: false,
  originals: {},
  constitution: null,
  sink: null,
  options: null,
  inIntercept: false,
  manifestFullFingerprint: null,
  suppressedPatterns: new Set(),
};

let _agentSessionId: string | null = null;

// eslint-disable-next-line @typescript-eslint/ban-ts-comment
// @ts-ignore — import.meta.url is ESM-only; CJS build uses __filename fallback
const _require = createRequire(typeof import.meta?.url === "string" ? import.meta.url : __filename);

// ── Helpers ──────────────────────────────────────────────────────────

const SHELL_OPERATORS = /[;|&`]|\$\(/;

const MODE_TO_ENFORCEMENT_LEVEL: Record<string, string> = {
  enforce: "halt",
  audit: "warn",
  passthrough: "log",
};

function parseBinary(command: string): { binary: string; argv: string[]; hasShellOperators: boolean } {
  const hasShellOperators = SHELL_OPERATORS.test(command);

  // Handle basic quoting (no shlex in Node, manual implementation)
  const parts = command.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g) ?? [];
  const cleaned = parts.map(p => p.replace(/^["']|["']$/g, ""));

  return {
    binary: path.basename(cleaned[0] ?? ""),
    argv: cleaned.slice(1),
    hasShellOperators,
  };
}

/**
 * Evaluate a shell pipeline/chain: split on shell operators and check each
 * sub-command independently. If ANY sub-command is halted, block the entire command.
 */
function extractSubCommands(command: string): string[] {
  // Split on pipeline/chain operators
  const mainParts = command.split(/\s*(?:;|&&|\|\||\|)\s*/).filter(Boolean);

  // Also extract commands from backtick subshells: `cmd`
  const backtickMatches = command.match(/`([^`]+)`/g) ?? [];
  const backtickCmds = backtickMatches.map(m => m.slice(1, -1).trim());

  // Also extract commands from $(...) subshells
  const dollarParenMatches = command.match(/\$\(([^)]+)\)/g) ?? [];
  const dollarCmds = dollarParenMatches.map(m => m.slice(2, -1).trim());

  return [...mainParts, ...backtickCmds, ...dollarCmds];
}

function evaluateShellPipeline(
  command: string,
  constitution: Constitution,
  mode: string,
): { blocked: boolean; decision: ReturnType<typeof evaluateCliAuthority>; blockedBinary?: string } {
  const subCommands = extractSubCommands(command);

  for (const subCmd of subCommands) {
    const { binary, argv } = parseBinary(subCmd);
    if (!binary) continue;

    const decision = evaluateCliAuthority(binary, argv, constitution);
    if (decision.decision === "halt") {
      return { blocked: true, decision, blockedBinary: binary };
    }
    if (decision.decision === "escalate" && mode === "enforce") {
      return { blocked: true, decision, blockedBinary: binary };
    }
  }

  return {
    blocked: false,
    decision: { decision: "allow", reason: "All commands in pipeline allowed", rule_id: undefined },
  };
}

function makeEnoentError(binary: string): NodeJS.ErrnoException {
  const err = new Error(`spawn ${binary} ENOENT`) as NodeJS.ErrnoException;
  err.code = "ENOENT";
  err.errno = -2;
  (err as unknown as Record<string, unknown>).syscall = "spawn";
  (err as unknown as Record<string, unknown>).path = binary;
  return err;
}

function computeInputHash(binary: string, argv: string[], cwd: string, envKeys: string[]): string {
  return hashObj({ args: argv, command: binary, cwd, env_keys: envKeys });
}

function computeActionHash(exitCode: number | null, stdout: string, stderr: string): string {
  return hashObj({ exit_code: exitCode, stderr, stdout });
}

function getEnvKeys(opts: Record<string, unknown>): string[] {
  const env = (opts.env as Record<string, string> | undefined) ?? process.env;
  return Object.keys(env).sort();
}

function getCwd(opts: Record<string, unknown>): string {
  return opts.cwd ? String(opts.cwd) : process.cwd();
}

function extractJustification(opts: Record<string, unknown> | undefined): {
  justification: string | undefined;
  cleanOpts: Record<string, unknown>;
} {
  if (!opts) return { justification: undefined, cleanOpts: {} };
  const justification = opts.justification as string | undefined;
  const cleanOpts = { ...opts };
  delete cleanOpts.justification;
  return { justification, cleanOpts };
}

function determineEventType(decision: string): string {
  switch (decision) {
    case "halt": return "cli_invocation_halted";
    case "escalate": return "cli_invocation_escalated";
    default: return "cli_invocation_allowed";
  }
}

function emitReceipt(params: {
  binary: string; argv: string[];
  inputHash: string; reasoningHash: string; actionHash: string;
  decision: string; reason: string; ruleId?: string;
  eventType: string; contextLimitation: string;
  exitCode: number | null; halted: boolean;
}): void {
  const ENFORCEMENT_ACTION_MAP: Record<string, string> = {
    halt: "halted",
    escalate: "escalated",
    allow: "allowed",
  };
  const enforcementAction = ENFORCEMENT_ACTION_MAP[params.decision] ?? "allowed";

  const opts = _state.options!;
  if (_agentSessionId === null) {
    _agentSessionId = randomUUID();
  }
  let receipt = generateReceipt({
    correlation_id: randomUUID(),
    inputs: { binary: params.binary, argv: params.argv, agent_id: opts.agentId },
    outputs: { exit_code: params.exitCode },
    checks: [],
    enforcement: {
      action: enforcementAction,
      reason: params.reason,
      failed_checks: [],
      enforcement_mode: MODE_TO_ENFORCEMENT_LEVEL[opts.mode ?? "enforce"] ?? "halt",
      timestamp: new Date().toISOString(),
    },
    enforcementSurface: "cli_interceptor",
    invariantsScope: "authority_only",
    event_type: params.eventType,
    context_limitation: params.contextLimitation,
    input_hash: params.inputHash,
    reasoning_hash: params.reasoningHash,
    action_hash: params.actionHash,
    assurance: "partial", // spec 7.3: authority-only interceptor, reasoning not evaluated
    content_mode: opts.contentMode ?? null,
    workflow_id: opts.workflowId ?? null,
    parent_receipts: opts.parentFingerprint ? [opts.parentFingerprint] : null,
    agent_identity: { agent_session_id: _agentSessionId },
  }) as unknown as Record<string, unknown>;

  if (opts.redactionConfig?.enabled) {
    const [redactedReceipt] = applyRedaction(receipt, opts.redactionConfig);
    receipt = redactedReceipt;
    receipt.content_mode = "redacted";
    receipt.content_mode_source = "local_config";
  }

  _state.sink!.store(receipt as unknown as Receipt).catch(() => {});
}

function shouldExecute(decision: string): boolean {
  const mode = _state.options?.mode ?? "enforce";
  if (mode === "passthrough" || mode === "audit") return true;
  // SAN-745: escalate fails closed in enforce mode, matching the Python SDK and the
  // in-pipeline escalate block in evaluateShellPipeline. Previously escalate fell
  // through to execute on the direct-argv entrypoints (spawn/spawnSync/execFile/
  // execFileSync/fork) and on exec/execSync commands without shell operators.
  if (decision === "halt" || decision === "escalate") return false;
  return true;
}

function effectiveDecision(decision: string): string {
  return decision;
}

/**
 * Evaluate authority and invariants for a command.
 * Returns the resolved decision info.
 */
function evaluate(binary: string, argv: string[], justification: string | undefined, cwd: string, envKeys: string[]) {
  const inputHash = computeInputHash(binary, argv, cwd, envKeys);
  const reasoningHash = justification ? hashContent(justification) : EMPTY_HASH;

  const authDecision = evaluateCliAuthority(binary, argv, _state.constitution!);
  const invariant = checkCliInvariants(binary, argv, _state.constitution!);

  let decision = authDecision.decision;
  let reason = authDecision.reason;
  if (invariant && invariant.verdict === "halt") {
    decision = "halt";
    reason = `Invariant ${invariant.id}: ${invariant.description}`;
  }

  const contextLimitation = justification ? "cli_execution" : "cli_no_justification";
  const eventType = determineEventType(decision);

  return { inputHash, reasoningHash, decision, reason, ruleId: authDecision.rule_id, contextLimitation, eventType };
}

// ── Patched functions ────────────────────────────────────────────────

function patchedExecSync(command: string | Buffer, options?: Record<string, unknown>): Buffer | string {
  // Re-entrancy guard: exec internally calls execFile; avoid double interception
  if (_state.inIntercept) {
    return (_state.originals["execSync"] as AnyFn)(command, options);
  }
  _state.inIntercept = true;
  try {
    const cmdStr = typeof command === "string" ? command : command.toString();
    const { binary, argv, hasShellOperators } = parseBinary(cmdStr);
    const { justification, cleanOpts } = extractJustification(options);
    const envKeys = getEnvKeys(cleanOpts);
    const cwd = getCwd(cleanOpts);

    // Shell operator detection: evaluate each sub-command independently
    if (hasShellOperators) {
      const mode = _state.options?.mode ?? "enforce";
      const pipeline = evaluateShellPipeline(cmdStr, _state.constitution!, mode);
      if (pipeline.blocked) {
        const blockedBin = pipeline.blockedBinary ?? binary;
        const inputHash = computeInputHash(blockedBin, [], cwd, envKeys);
        const reasoningHash = justification ? hashContent(justification) : EMPTY_HASH;
        const actionHash = computeActionHash(null, "", "");
        emitReceipt({
          binary: blockedBin, argv: [],
          inputHash, reasoningHash, actionHash,
          decision: pipeline.decision.decision,
          reason: pipeline.decision.reason,
          ruleId: pipeline.decision.rule_id,
          contextLimitation: justification ? "cli_execution" : "cli_no_justification",
          eventType: determineEventType(pipeline.decision.decision),
          exitCode: null, halted: true,
        });
        throw makeEnoentError(blockedBin);
      }
    }

    const ev = evaluate(binary, argv, justification, cwd, envKeys);

    if (!shouldExecute(ev.decision)) {
      if (!_checkAndEmitCliAnomaly(binary)) {
        const actionHash = computeActionHash(null, "", "");
        emitReceipt({ binary, argv, ...ev, actionHash, exitCode: null, halted: true });
      }
      throw makeEnoentError(binary);
    }

    try {
      const result = (_state.originals["execSync"] as AnyFn)(command, cleanOpts);
      const stdout = typeof result === "string" ? result : result.toString("utf-8");
      const actionHash = computeActionHash(0, stdout, "");
      emitReceipt({ binary, argv, ...ev, decision: effectiveDecision(ev.decision), actionHash, exitCode: 0, halted: false });
      return result;
    } catch (err: unknown) {
      const e = err as Record<string, unknown>;
      const exitCode = (e.status as number) ?? 1;
      const stderr = e.stderr ? String(e.stderr) : "";
      const stdout = e.stdout ? String(e.stdout) : "";
      const actionHash = computeActionHash(exitCode, stdout, stderr);
      emitReceipt({ binary, argv, ...ev, decision: effectiveDecision(ev.decision), actionHash, exitCode, halted: false });
      throw err;
    }
  } finally {
    _state.inIntercept = false;
  }
}

function patchedSpawnSync(
  command: string,
  args?: readonly string[] | Record<string, unknown>,
  options?: Record<string, unknown>,
): SpawnSyncReturns<Buffer | string> {
  if (_state.inIntercept) {
    return (_state.originals["spawnSync"] as AnyFn)(command, args, options);
  }
  _state.inIntercept = true;
  try {
    let actualArgs: string[];
    let opts: Record<string, unknown>;
    if (Array.isArray(args)) {
      actualArgs = args as string[];
      opts = (options as Record<string, unknown>) ?? {};
    } else if (args && typeof args === "object") {
      actualArgs = [];
      opts = args as Record<string, unknown>;
    } else {
      actualArgs = [];
      opts = (options as Record<string, unknown>) ?? {};
    }

    const binary = path.basename(command);
    const { justification, cleanOpts } = extractJustification(opts);
    const envKeys = getEnvKeys(cleanOpts);
    const cwd = getCwd(cleanOpts);
    const ev = evaluate(binary, actualArgs, justification, cwd, envKeys);

    if (!shouldExecute(ev.decision)) {
      if (!_checkAndEmitCliAnomaly(binary)) {
        const actionHash = computeActionHash(null, "", "");
        emitReceipt({ binary, argv: actualArgs, ...ev, actionHash, exitCode: null, halted: true });
      }
      throw makeEnoentError(binary);
    }

    const result = (_state.originals["spawnSync"] as AnyFn)(command, actualArgs, cleanOpts);
    const stdout = result.stdout ? String(result.stdout) : "";
    const stderr = result.stderr ? String(result.stderr) : "";
    const exitCode = result.status ?? 0;
    const actionHash = computeActionHash(exitCode, stdout, stderr);
    emitReceipt({ binary, argv: actualArgs, ...ev, decision: effectiveDecision(ev.decision), actionHash, exitCode, halted: false });
    return result;
  } finally {
    _state.inIntercept = false;
  }
}

function patchedExec(
  command: string,
  optionsOrCallback?: Record<string, unknown> | AnyFn,
  maybeCallback?: AnyFn,
): ChildProcess {
  if (_state.inIntercept) {
    return (_state.originals["exec"] as AnyFn)(command, optionsOrCallback, maybeCallback);
  }
  _state.inIntercept = true;
  try {
    let opts: Record<string, unknown>;
    let callback: AnyFn | undefined;
    if (typeof optionsOrCallback === "function") {
      callback = optionsOrCallback;
      opts = {};
    } else {
      opts = (optionsOrCallback as Record<string, unknown>) ?? {};
      callback = maybeCallback as AnyFn | undefined;
    }

    const { binary, argv, hasShellOperators } = parseBinary(command);
    const { justification, cleanOpts } = extractJustification(opts);
    const envKeys = getEnvKeys(cleanOpts);
    const cwd = getCwd(cleanOpts);

    // Shell operator detection: evaluate each sub-command independently
    if (hasShellOperators) {
      const mode = _state.options?.mode ?? "enforce";
      const pipeline = evaluateShellPipeline(command, _state.constitution!, mode);
      if (pipeline.blocked) {
        const blockedBin = pipeline.blockedBinary ?? binary;
        const inputHash = computeInputHash(blockedBin, [], cwd, envKeys);
        const reasoningHash = justification ? hashContent(justification) : EMPTY_HASH;
        const actionHash = computeActionHash(null, "", "");
        emitReceipt({
          binary: blockedBin, argv: [],
          inputHash, reasoningHash, actionHash,
          decision: pipeline.decision.decision,
          reason: pipeline.decision.reason,
          ruleId: pipeline.decision.rule_id,
          contextLimitation: justification ? "cli_execution" : "cli_no_justification",
          eventType: determineEventType(pipeline.decision.decision),
          exitCode: null, halted: true,
        });
        if (callback) {
          process.nextTick(() => callback!(makeEnoentError(blockedBin), "", ""));
        }
        return (_state.originals["spawn"] as AnyFn)("true", [], { stdio: "ignore" });
      }
    }

    const ev = evaluate(binary, argv, justification, cwd, envKeys);

    if (!shouldExecute(ev.decision)) {
      if (!_checkAndEmitCliAnomaly(binary)) {
        const actionHash = computeActionHash(null, "", "");
        emitReceipt({ binary, argv, ...ev, actionHash, exitCode: null, halted: true });
      }
      if (callback) {
        process.nextTick(() => callback!(makeEnoentError(binary), "", ""));
      }
      // Return a ChildProcess from a harmless no-op command
      return (_state.originals["spawn"] as AnyFn)("true", [], { stdio: "ignore" });
    }

    const wrappedCallback = callback
      ? (err: Error | null, stdout: string | Buffer, stderr: string | Buffer) => {
          const stdoutStr = stdout ? String(stdout) : "";
          const stderrStr = stderr ? String(stderr) : "";
          const exitCode = err ? ((err as unknown as Record<string, unknown>).code as number ?? 1) : 0;
          const actionHash = computeActionHash(exitCode, stdoutStr, stderrStr);
          emitReceipt({ binary, argv, ...ev, decision: effectiveDecision(ev.decision), actionHash, exitCode, halted: false });
          callback!(err, stdout, stderr);
        }
      : undefined;

    if (wrappedCallback) {
      return (_state.originals["exec"] as AnyFn)(command, cleanOpts, wrappedCallback);
    }

    const child = (_state.originals["exec"] as AnyFn)(command, cleanOpts) as ChildProcess;
    let stdoutBuf = "";
    let stderrBuf = "";
    child.stdout?.on("data", (chunk: Buffer | string) => { stdoutBuf += String(chunk); });
    child.stderr?.on("data", (chunk: Buffer | string) => { stderrBuf += String(chunk); });
    child.on("close", (code: number | null) => {
      const actionHash = computeActionHash(code ?? 0, stdoutBuf, stderrBuf);
      emitReceipt({ binary, argv, ...ev, decision: effectiveDecision(ev.decision), actionHash, exitCode: code ?? 0, halted: false });
    });
    return child;
  } finally {
    _state.inIntercept = false;
  }
}

function patchedExecFileSync(
  file: string,
  args?: readonly string[] | Record<string, unknown>,
  options?: Record<string, unknown>,
): Buffer | string {
  if (_state.inIntercept) {
    return (_state.originals["execFileSync"] as AnyFn)(file, args, options);
  }
  _state.inIntercept = true;
  try {
    let actualArgs: string[];
    let opts: Record<string, unknown>;
    if (Array.isArray(args)) {
      actualArgs = args as string[];
      opts = (options as Record<string, unknown>) ?? {};
    } else if (args && typeof args === "object") {
      actualArgs = [];
      opts = args as Record<string, unknown>;
    } else {
      actualArgs = [];
      opts = (options as Record<string, unknown>) ?? {};
    }

    const binary = path.basename(file);
    const { justification, cleanOpts } = extractJustification(opts);
    const envKeys = getEnvKeys(cleanOpts);
    const cwd = getCwd(cleanOpts);
    const ev = evaluate(binary, actualArgs, justification, cwd, envKeys);

    if (!shouldExecute(ev.decision)) {
      if (!_checkAndEmitCliAnomaly(binary)) {
        const actionHash = computeActionHash(null, "", "");
        emitReceipt({ binary, argv: actualArgs, ...ev, actionHash, exitCode: null, halted: true });
      }
      throw makeEnoentError(binary);
    }

    try {
      const result = (_state.originals["execFileSync"] as AnyFn)(file, actualArgs, cleanOpts);
      const stdout = typeof result === "string" ? result : result.toString("utf-8");
      const actionHash = computeActionHash(0, stdout, "");
      emitReceipt({ binary, argv: actualArgs, ...ev, decision: effectiveDecision(ev.decision), actionHash, exitCode: 0, halted: false });
      return result;
    } catch (err: unknown) {
      const e = err as Record<string, unknown>;
      const exitCode = (e.status as number) ?? 1;
      const stderr = e.stderr ? String(e.stderr) : "";
      const stdout = e.stdout ? String(e.stdout) : "";
      const actionHash = computeActionHash(exitCode, stdout, stderr);
      emitReceipt({ binary, argv: actualArgs, ...ev, decision: effectiveDecision(ev.decision), actionHash, exitCode, halted: false });
      throw err;
    }
  } finally {
    _state.inIntercept = false;
  }
}

function patchedExecFile(
  file: string,
  argsOrOptsOrCb?: readonly string[] | Record<string, unknown> | AnyFn,
  optsOrCb?: Record<string, unknown> | AnyFn,
  maybeCb?: AnyFn,
): ChildProcess {
  if (_state.inIntercept) {
    return (_state.originals["execFile"] as AnyFn)(file, argsOrOptsOrCb, optsOrCb, maybeCb);
  }
  _state.inIntercept = true;
  try {
    let actualArgs: string[];
    let opts: Record<string, unknown>;
    let callback: AnyFn | undefined;

    if (typeof argsOrOptsOrCb === "function") {
      actualArgs = []; opts = {}; callback = argsOrOptsOrCb;
    } else if (Array.isArray(argsOrOptsOrCb)) {
      actualArgs = argsOrOptsOrCb as string[];
      if (typeof optsOrCb === "function") { opts = {}; callback = optsOrCb; }
      else { opts = (optsOrCb as Record<string, unknown>) ?? {}; callback = maybeCb; }
    } else if (argsOrOptsOrCb && typeof argsOrOptsOrCb === "object") {
      actualArgs = [];
      opts = argsOrOptsOrCb as Record<string, unknown>;
      callback = typeof optsOrCb === "function" ? optsOrCb : maybeCb;
    } else {
      actualArgs = []; opts = {};
      callback = typeof optsOrCb === "function" ? optsOrCb : maybeCb;
    }

    const binary = path.basename(file);
    const { justification, cleanOpts } = extractJustification(opts);
    const envKeys = getEnvKeys(cleanOpts);
    const cwd = getCwd(cleanOpts);
    const ev = evaluate(binary, actualArgs, justification, cwd, envKeys);

    if (!shouldExecute(ev.decision)) {
      if (!_checkAndEmitCliAnomaly(binary)) {
        const actionHash = computeActionHash(null, "", "");
        emitReceipt({ binary, argv: actualArgs, ...ev, actionHash, exitCode: null, halted: true });
      }
      if (callback) {
        process.nextTick(() => callback!(makeEnoentError(binary), "", ""));
      }
      return (_state.originals["spawn"] as AnyFn)("true", [], { stdio: "ignore" });
    }

    const wrappedCallback = callback
      ? (err: Error | null, stdout: string | Buffer, stderr: string | Buffer) => {
          const stdoutStr = stdout ? String(stdout) : "";
          const stderrStr = stderr ? String(stderr) : "";
          const exitCode = err ? ((err as unknown as Record<string, unknown>).code as number ?? 1) : 0;
          const actionHash = computeActionHash(exitCode, stdoutStr, stderrStr);
          emitReceipt({ binary, argv: actualArgs, ...ev, decision: effectiveDecision(ev.decision), actionHash, exitCode, halted: false });
          callback!(err, stdout, stderr);
        }
      : undefined;

    if (wrappedCallback) {
      return (_state.originals["execFile"] as AnyFn)(file, actualArgs, cleanOpts, wrappedCallback);
    }

    const child = (_state.originals["execFile"] as AnyFn)(file, actualArgs, cleanOpts) as ChildProcess;
    let stdoutBuf = "";
    let stderrBuf = "";
    child.stdout?.on("data", (chunk: Buffer | string) => { stdoutBuf += String(chunk); });
    child.stderr?.on("data", (chunk: Buffer | string) => { stderrBuf += String(chunk); });
    child.on("close", (code: number | null) => {
      const actionHash = computeActionHash(code ?? 0, stdoutBuf, stderrBuf);
      emitReceipt({ binary, argv: actualArgs, ...ev, decision: effectiveDecision(ev.decision), actionHash, exitCode: code ?? 0, halted: false });
    });
    return child;
  } finally {
    _state.inIntercept = false;
  }
}

function patchedSpawn(
  command: string,
  argsOrOpts?: readonly string[] | Record<string, unknown>,
  options?: Record<string, unknown>,
): ChildProcess {
  if (_state.inIntercept) {
    return (_state.originals["spawn"] as AnyFn)(command, argsOrOpts, options);
  }
  _state.inIntercept = true;
  try {
    let actualArgs: string[];
    let opts: Record<string, unknown>;
    if (Array.isArray(argsOrOpts)) {
      actualArgs = argsOrOpts as string[];
      opts = (options as Record<string, unknown>) ?? {};
    } else if (argsOrOpts && typeof argsOrOpts === "object") {
      actualArgs = [];
      opts = argsOrOpts as Record<string, unknown>;
    } else {
      actualArgs = [];
      opts = (options as Record<string, unknown>) ?? {};
    }

    const binary = path.basename(command);
    const { justification, cleanOpts } = extractJustification(opts);
    const envKeys = getEnvKeys(cleanOpts);
    const cwd = getCwd(cleanOpts);
    const ev = evaluate(binary, actualArgs, justification, cwd, envKeys);

    if (!shouldExecute(ev.decision)) {
      if (!_checkAndEmitCliAnomaly(binary)) {
        const actionHash = computeActionHash(null, "", "");
        emitReceipt({ binary, argv: actualArgs, ...ev, actionHash, exitCode: null, halted: true });
      }
      throw makeEnoentError(binary);
    }

    const child = (_state.originals["spawn"] as AnyFn)(command, actualArgs, cleanOpts) as ChildProcess;
    let stdoutBuf = "";
    let stderrBuf = "";
    child.stdout?.on("data", (chunk: Buffer | string) => { stdoutBuf += String(chunk); });
    child.stderr?.on("data", (chunk: Buffer | string) => { stderrBuf += String(chunk); });
    child.on("close", (code: number | null) => {
      const actionHash = computeActionHash(code ?? 0, stdoutBuf, stderrBuf);
      emitReceipt({ binary, argv: actualArgs, ...ev, decision: effectiveDecision(ev.decision), actionHash, exitCode: code ?? 0, halted: false });
    });
    return child;
  } finally {
    _state.inIntercept = false;
  }
}

function patchedFork(
  modulePath: string,
  argsOrOpts?: readonly string[] | Record<string, unknown>,
  options?: Record<string, unknown>,
): ChildProcess {
  if (_state.inIntercept) {
    return (_state.originals["fork"] as AnyFn)(modulePath, argsOrOpts, options);
  }
  _state.inIntercept = true;
  try {
    let actualArgs: string[];
    let opts: Record<string, unknown>;
    if (Array.isArray(argsOrOpts)) {
      actualArgs = argsOrOpts as string[];
      opts = (options as Record<string, unknown>) ?? {};
    } else if (argsOrOpts && typeof argsOrOpts === "object") {
      actualArgs = [];
      opts = argsOrOpts as Record<string, unknown>;
    } else {
      actualArgs = [];
      opts = (options as Record<string, unknown>) ?? {};
    }

    const binary = "node";
    const forkArgs = [modulePath, ...actualArgs];
    const { justification, cleanOpts } = extractJustification(opts);
    const envKeys = getEnvKeys(cleanOpts);
    const cwd = getCwd(cleanOpts);
    const ev = evaluate(binary, forkArgs, justification, cwd, envKeys);

    if (!shouldExecute(ev.decision)) {
      if (!_checkAndEmitCliAnomaly(binary)) {
        const actionHash = computeActionHash(null, "", "");
        emitReceipt({ binary, argv: forkArgs, ...ev, actionHash, exitCode: null, halted: true });
      }
      throw makeEnoentError(binary);
    }

    const child = (_state.originals["fork"] as AnyFn)(modulePath, actualArgs, cleanOpts) as ChildProcess;
    child.on("close", (code: number | null) => {
      const actionHash = computeActionHash(code ?? 0, "", "");
      emitReceipt({ binary, argv: forkArgs, ...ev, decision: effectiveDecision(ev.decision), actionHash, exitCode: code ?? 0, halted: false });
    });
    return child;
  } finally {
    _state.inIntercept = false;
  }
}

// ── Public API ───────────────────────────────────────────────────────

export async function patchChildProcess(options: PatchOptions): Promise<void> {
  if (_state.active) return;

  const { loadConstitution } = await import("../constitution.js");
  _state.constitution = loadConstitution(options.constitutionPath);
  _state.sink = options.sink;
  _state.options = options;

  const cp = _require("node:child_process");

  _state.originals["spawn"] = cp.spawn;
  _state.originals["spawnSync"] = cp.spawnSync;
  _state.originals["exec"] = cp.exec;
  _state.originals["execSync"] = cp.execSync;
  _state.originals["execFile"] = cp.execFile;
  _state.originals["execFileSync"] = cp.execFileSync;
  _state.originals["fork"] = cp.fork;

  cp.spawn = patchedSpawn;
  cp.spawnSync = patchedSpawnSync;
  cp.exec = patchedExec;
  cp.execSync = patchedExecSync;
  cp.execFile = patchedExecFile;
  cp.execFileSync = patchedExecFileSync;
  cp.fork = patchedFork;

  _state.active = true;

  // SAN-209: emit per-surface session_manifest receipt for the CLI surface
  try {
    _emitCliSessionManifest();
  } catch (exc) {
    if (options.mode === "enforce" || options.mode === undefined) {
      _state.active = false;
      unpatchChildProcess();
      throw new Error(
        `sanna CLI interceptor: failed to emit session_manifest in enforce ` +
        `mode; refusing to start. Cause: ${exc instanceof Error ? exc.message : exc}`
      );
    } else {
      console.warn(
        `sanna CLI interceptor: session_manifest emission failed in ` +
        `${options.mode} mode; continuing. Cause: ${exc instanceof Error ? exc.message : exc}`
      );
    }
  }
}

export function unpatchChildProcess(): void {
  if (!_state.active) return;

  const cp = _require("node:child_process");

  cp.spawn = _state.originals["spawn"];
  cp.spawnSync = _state.originals["spawnSync"];
  cp.exec = _state.originals["exec"];
  cp.execSync = _state.originals["execSync"];
  cp.execFile = _state.originals["execFile"];
  cp.execFileSync = _state.originals["execFileSync"];
  cp.fork = _state.originals["fork"];

  _state.originals = {};
  _state.constitution = null;
  _state.sink = null;
  _state.options = null;
  _state.inIntercept = false;
  _state.active = false;
  _state.manifestFullFingerprint = null;
  _state.suppressedPatterns = new Set();
}

function _emitCliSessionManifest(): void {
  if (_state.constitution === null || _state.sink === null || _state.options === null) {
    throw new Error("CLI manifest emission requires constitution + sink + options");
  }

  const constitution = _state.constitution;
  const sink = _state.sink;
  const contentMode = _state.options.contentMode;
  const signingKey = _state.options.signingKey;
  const agentId = _state.options.agentId;

  // SAN-487: source enforcement state directly from constitution. Do NOT read
  // from manifestExt -- that's subject to contentMode redaction. Population
  // happens BEFORE generateManifest so the cache is populated even if
  // manifest generation fails.
  _state.suppressedPatterns = getSuppressedPatterns(constitution, "cli");

  let manifestExt: Record<string, unknown>;
  let statusOverride: "PASS" | "FAIL" = "PASS";
  try {
    manifestExt = generateManifest(
      constitution,
      undefined,
      ["cli"],
      contentMode,
    ) as unknown as Record<string, unknown>;
  } catch {
    statusOverride = "FAIL";
    manifestExt = { version: "0.1", composition_basis: "static", surfaces: {} };
  }

  const correlationId = `manifest-cli-${randomUUID().replace(/-/g, "").slice(0, 12)}`;

  const receipt = generateReceipt({
    correlation_id: correlationId,
    inputs: { query: "session_manifest" },
    outputs: { response: "" },
    checks: [],
    status: statusOverride,
    enforcementSurface: "cli_interceptor",
    invariantsScope: "none",
    event_type: "session_manifest",
    extensions: { "com.sanna.manifest": manifestExt },
    content_mode: contentMode ?? null,
    content_mode_source: contentMode ? "local_config" : null,
  }) as Record<string, unknown>;

  // SAN-397: capture fingerprint for anomaly emission (suppressedPatterns set above)
  _state.manifestFullFingerprint = receipt.full_fingerprint as string;

  let finalReceipt: Record<string, unknown> = receipt;
  if (signingKey) {
    try {
      const keyObject = createPrivateKey({ key: signingKey, format: "pem" });
      finalReceipt = signReceipt(receipt, keyObject, agentId) as unknown as Record<string, unknown>;
    } catch {
      // Key conversion failure -- emit unsigned rather than drop the manifest
    }
  }

  const result = sink.store(finalReceipt as unknown as Receipt);
  if (result instanceof Promise) {
    result.catch((exc) => { throw exc; });
  }
}

// ── SAN-397: CLI anomaly emission ────────────────────────────────────

function _emitCliInvocationAnomaly(binary: string): void {
  if (_agentSessionId === null) {
    _agentSessionId = randomUUID();
  }
  const opts = _state.options!;
  const correlationId = `anomaly-cli-${randomUUID().replace(/-/g, "").slice(0, 12)}`;
  // Spec 2.22.5: inputs.query carries the same treated name as
  // attempted_command (cleartext only under full / unset contentMode).
  const treatedCommand = redactAttemptedField(binary, opts.contentMode);

  const receipt = generateReceipt({
    correlation_id: correlationId,
    inputs: { query: `subprocess name=${treatedCommand}` },
    outputs: { content: null },
    checks: [],
    enforcement: {
      action: "halted",
      reason: "command_suppressed_by_constitution",
      enforcement_mode: MODE_TO_ENFORCEMENT_LEVEL[opts.mode ?? "enforce"] ?? "halt",
      failed_checks: [],
      timestamp: new Date().toISOString(),
    },
    enforcementSurface: "cli_interceptor",
    invariantsScope: "authority_only",
    extensions: {
      "com.sanna.anomaly": {
        attempted_command: treatedCommand,
        suppression_basis: "session_manifest",
      },
    },
    parent_receipts: [_state.manifestFullFingerprint!],
    event_type: "cli_invocation_anomaly",
    content_mode: opts.contentMode ?? null,
    content_mode_source: opts.contentMode ? "local_config" : null,
    agent_identity: { agent_session_id: _agentSessionId },
  }) as Record<string, unknown>;

  let finalReceipt: Record<string, unknown> = receipt;
  if (opts.signingKey) {
    try {
      const keyObject = createPrivateKey({ key: opts.signingKey, format: "pem" });
      finalReceipt = signReceipt(receipt, keyObject, opts.agentId) as unknown as Record<string, unknown>;
    } catch {
      // Key conversion failure -- emit unsigned
    }
  }

  _state.sink!.store(finalReceipt as unknown as Receipt).catch((err) => {
    console.error(`cli_invocation_anomaly persist failed: ${err}`);
  });
}

function _checkAndEmitCliAnomaly(binary: string): boolean {
  if (
    _state.constitution?.authority_boundaries?.anomaly_tracking?.cli &&
    _state.suppressedPatterns.has(binary) &&
    _state.manifestFullFingerprint
  ) {
    _emitCliInvocationAnomaly(binary);
    return true;
  }
  return false;
}
