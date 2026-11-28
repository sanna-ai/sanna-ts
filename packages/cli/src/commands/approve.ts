import { Command } from "commander";
import {
  readFileSync,
  existsSync,
  mkdirSync,
  openSync,
  writeSync,
  closeSync,
  unlinkSync,
  statSync,
  realpathSync,
} from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { randomBytes } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";
import {
  loadConstitution,
  loadPrivateKey,
  loadPublicKey,
  getKeyId,
  computeConstitutionRevision,
  createConstitutionApproval,
  addConstitutionApproval,
  isConstitutionApprovalEnvelope,
  safeWriteFile,
} from "@sanna-ai/core";
import type {
  Constitution,
  ConstitutionApprovalEnvelope,
  ConstitutionRevision,
} from "@sanna-ai/core";

export interface ApproveOptions {
  privateKey: string;
  /** Trusted author public key, obtained independently of the constitution. */
  authorPublicKey?: string;
  /** Trusted, eligible approver public keys (repeatable). */
  approverPublicKey?: string | string[];
  requester?: string;
  requiredApprovals?: string;
  expiresInHours?: string;
  approvalFile?: string;
  /**
   * How long to wait for another signer's in-progress transaction on the
   * same sidecar before giving up (programmatic use; default 10s).
   */
  lockTimeoutMs?: number;
}

const DEFAULT_REQUESTER = "approver@sanna.dev";
const DEFAULT_LOCK_TIMEOUT_MS = 10_000;

class ApproveRefusal extends Error {}

function toList(v: string | string[] | undefined): string[] {
  if (v === undefined) return [];
  return (Array.isArray(v) ? v : [v]).filter((p) => p !== "");
}

function parseRequiredApprovals(raw: string | undefined): number | undefined {
  if (raw === undefined) return undefined;
  if (!/^[1-9]\d*$/.test(raw.trim())) {
    throw new ApproveRefusal(`--required-approvals must be a positive integer, got '${raw}'`);
  }
  const n = Number(raw.trim());
  if (!Number.isSafeInteger(n)) {
    throw new ApproveRefusal(`--required-approvals is out of range: '${raw}'`);
  }
  return n;
}

function parseExpiresInHours(raw: string | undefined): number | undefined {
  if (raw === undefined) return undefined;
  if (!/^\d+(\.\d+)?$/.test(raw.trim())) {
    throw new ApproveRefusal(`--expires-in-hours must be a positive number, got '${raw}'`);
  }
  const h = Number(raw.trim());
  if (!Number.isFinite(h) || h <= 0) {
    throw new ApproveRefusal(`--expires-in-hours must be a positive number, got '${raw}'`);
  }
  return h;
}

function deriveApprovalPath(constitutionFile: string): string {
  const derived = constitutionFile.replace(/\.(yaml|yml)$/, ".approval.json");
  return derived === constitutionFile ? `${constitutionFile}.approval.json` : derived;
}

/**
 * Resolve the sidecar to a canonical path (parent directory symlinks
 * resolved) so the lock, the alias check and the atomic write all address
 * the same file. The final component is left as-is: if it is a symlink the
 * alias check and safeWriteFile both see it.
 */
function canonicalSidecarPath(path: string): string {
  const abs = resolve(path);
  const dir = dirname(abs);
  mkdirSync(dir, { recursive: true });
  return join(realpathSync.native(dir), basename(abs));
}

/**
 * Refuse a sidecar that is, or resolves to, the source constitution:
 * same path, symlink, or hard link (same device + inode).
 */
function assertNotAliasingConstitution(sidecar: string, constitutionFile: string): void {
  const constitutionReal = realpathSync.native(constitutionFile);
  let aliases = sidecar === constitutionReal;
  if (!aliases && existsSync(sidecar)) {
    const s = statSync(sidecar);
    const c = statSync(constitutionReal);
    aliases = (s.dev === c.dev && s.ino === c.ino) || realpathSync.native(sidecar) === constitutionReal;
  }
  if (aliases) {
    throw new ApproveRefusal(
      `Approval file ${sidecar} aliases the constitution ${constitutionFile}; refusing to write. ` +
        "Choose a separate --approval-file path.",
    );
  }
}

function readSidecarBytes(path: string): string | null {
  return existsSync(path) ? readFileSync(path, "utf-8") : null;
}

/**
 * Exact author-signed revision of a constitution under the trusted author
 * key, or null if it cannot be established (unsigned, v1, or not signed by
 * the trusted author). A null result is never written: the approval core
 * refuses it with its own author_unverified error.
 */
function trustedRevisionOrNull(
  constitution: Constitution,
  trustedAuthorKey: KeyObject,
): ConstitutionRevision | null {
  try {
    return computeConstitutionRevision(constitution, trustedAuthorKey);
  } catch {
    return null;
  }
}

function sameRevision(a: ConstitutionRevision | null, b: ConstitutionRevision | null): boolean {
  if (a === null || b === null) return a === b;
  return (
    a.policy_hash === b.policy_hash &&
    a.author_key_id === b.author_key_id &&
    a.signature_scheme === b.signature_scheme &&
    a.revision_digest === b.revision_digest
  );
}

function staleConstitutionRefusal(constitutionFile: string, when: string): ApproveRefusal {
  return new ApproveRefusal(
    `Approval is stale: ${constitutionFile} changed ${when}, so its current author-signed ` +
      "revision is not the one this approval was started for. Nothing was written. Review the " +
      "current constitution and re-run the command.",
  );
}

/**
 * Acquire an exclusive lock for the sidecar via O_CREAT|O_EXCL on
 * `<sidecar>.lock`. Every approve run holds it for its whole
 * read → verify → sign → atomic-replace transaction, so concurrent signers
 * are serialized and none can overwrite another's committed approval.
 * Waits up to timeoutMs, then refuses with an explicit retry instruction.
 */
async function acquireSidecarLock(sidecar: string, timeoutMs: number): Promise<() => void> {
  const lockPath = `${sidecar}.lock`;
  const token = `${process.pid}:${randomBytes(16).toString("hex")}`;
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    let fd: number | undefined;
    try {
      fd = openSync(lockPath, "wx", 0o600);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
    }
    if (fd !== undefined) {
      try {
        writeSync(fd, token);
      } finally {
        closeSync(fd);
      }
      return () => {
        // Only remove the lock if it is still ours.
        try {
          if (readFileSync(lockPath, "utf-8") === token) unlinkSync(lockPath);
        } catch {
          // Already gone.
        }
      };
    }
    if (Date.now() >= deadline) {
      throw new ApproveRefusal(
        `Another approval is in progress on ${sidecar} (lock ${lockPath}); nothing was written. ` +
          "Retry the command. If no approve command is running, a previous run was interrupted: " +
          "remove the lock file and retry.",
      );
    }
    await sleep(20 + Math.floor(Math.random() * 40));
  }
}

export async function runApprove(
  constitutionFile: string,
  options: ApproveOptions,
): Promise<void> {
  try {
    await approve(constitutionFile, options);
  } catch (e) {
    console.error(`Error: ${(e as Error).message}`);
    process.exitCode = 1;
  }
}

async function approve(constitutionFile: string, options: ApproveOptions): Promise<void> {
  if (!options.authorPublicKey) {
    throw new ApproveRefusal(
      "--author-public-key is required: the constitution author must be verified with a " +
        "trusted key obtained independently of the document",
    );
  }
  const approverKeyPaths = toList(options.approverPublicKey);
  if (approverKeyPaths.length === 0) {
    throw new ApproveRefusal(
      "--approver-public-key is required (repeat it for each trusted, eligible approver)",
    );
  }
  const requiredApprovals = parseRequiredApprovals(options.requiredApprovals);
  const expiresInHours = parseExpiresInHours(options.expiresInHours);
  if (options.requester !== undefined && options.requester.trim() === "") {
    throw new ApproveRefusal("--requester must be a non-empty string");
  }

  // The revision this approval was started for. A queued approver must not
  // sign (or create a request for) any other revision that lands meanwhile.
  const requestedConstitution = loadConstitution(constitutionFile);
  if (!requestedConstitution.provenance.signature?.value) {
    throw new ApproveRefusal("Constitution is not Ed25519-signed. Sign it first with `sanna sign`.");
  }

  const authorKey = loadPublicKey(options.authorPublicKey);
  const approverKeys = approverKeyPaths.map((p) => loadPublicKey(p));
  const privateKey = loadPrivateKey(options.privateKey);
  const pinnedRevision = trustedRevisionOrNull(requestedConstitution, authorKey);

  /**
   * Re-read the constitution from disk and require that its trusted-author
   * revision is exactly the pinned one. Returns the freshly read document.
   */
  function rereadPinnedConstitution(when: string): Constitution {
    let current: Constitution;
    try {
      current = loadConstitution(constitutionFile);
    } catch (e) {
      throw new ApproveRefusal(
        `Could not re-read ${constitutionFile} ${when} (${(e as Error).message}); nothing was written. ` +
          "Re-run the command once the constitution is in place.",
      );
    }
    if (!sameRevision(pinnedRevision, trustedRevisionOrNull(current, authorKey))) {
      throw staleConstitutionRefusal(constitutionFile, when);
    }
    return current;
  }

  const approvalFile = canonicalSidecarPath(options.approvalFile ?? deriveApprovalPath(constitutionFile));
  assertNotAliasingConstitution(approvalFile, constitutionFile);

  const release = await acquireSidecarLock(
    approvalFile,
    options.lockTimeoutMs ?? DEFAULT_LOCK_TIMEOUT_MS,
  );
  const updated = ((): ConstitutionApprovalEnvelope => {
    try {
      return commitUnderLock();
    } finally {
      release();
    }
  })();

  function commitUnderLock(): ConstitutionApprovalEnvelope {
    // Read inside the lock: this run sees every previously committed approval.
    const originalBytes = readSidecarBytes(approvalFile);
    // Also re-read the constitution inside the lock: an author edit that
    // landed while this run was queued makes the pinned revision stale.
    const constitution = rereadPinnedConstitution("while this approval was queued for the sidecar lock");

    let base: unknown;
    if (originalBytes !== null) {
      try {
        base = JSON.parse(originalBytes);
      } catch {
        throw new ApproveRefusal(`${approvalFile} is not valid JSON; refusing to overwrite it`);
      }
      // Explicit terms must match the authenticated request; they cannot be
      // changed by a later approver.
      if (isConstitutionApprovalEnvelope(base)) {
        const terms = (base as ConstitutionApprovalEnvelope).terms;
        if (requiredApprovals !== undefined && terms?.required_approvals !== requiredApprovals) {
          throw new ApproveRefusal(
            `--required-approvals ${requiredApprovals} conflicts with the existing request ` +
              `(${String(terms?.required_approvals)}); start a fresh approval file to change terms`,
          );
        }
        if (options.requester !== undefined && terms?.requester !== options.requester) {
          throw new ApproveRefusal(
            "--requester conflicts with the existing request; start a fresh approval file to change terms",
          );
        }
        if (expiresInHours !== undefined) {
          console.error(
            "Warning: --expires-in-hours is ignored for an existing request; its expiry is fixed by the signed terms.",
          );
        }
      }
    } else {
      base = createConstitutionApproval(constitution, authorKey, {
        requester: options.requester ?? DEFAULT_REQUESTER,
        required_approvals: requiredApprovals,
        expires_in_hours: expiresInHours,
      });
    }

    // Verifies author (v2 only), revision binding, terms, window and existing
    // approvals before anything is written. Throws (no write) on stale,
    // expired, invalid, legacy, duplicate or ineligible input.
    const next = addConstitutionApproval(base, constitution, authorKey, privateKey, approverKeys);
    if (!sameRevision(next.terms.revision, pinnedRevision)) {
      throw staleConstitutionRefusal(constitutionFile, "before the approval was signed");
    }

    // Defence in depth against writers that bypass the lock.
    if (readSidecarBytes(approvalFile) !== originalBytes) {
      throw new ApproveRefusal(
        `${approvalFile} was modified outside the approval lock; nothing was written. Retry the command.`,
      );
    }
    assertNotAliasingConstitution(approvalFile, constitutionFile);
    // Authors do not take the sidecar lock, so recheck the exact revision as
    // the last step before the write: an edit that landed while this run was
    // signing aborts the write and leaves both files untouched.
    rereadPinnedConstitution("while this approval was being signed");
    // Atomic temp-file + rename, still under the lock.
    safeWriteFile(approvalFile, JSON.stringify(next, null, 2) + "\n");
    return next;
  }

  const keyId = getKeyId(privateKey);
  console.log(`Approval signed and saved to ${approvalFile}`);
  console.log();
  console.log(`  Constitution: ${constitutionFile}`);
  console.log(`  Policy hash:  ${updated.terms.revision.policy_hash.slice(0, 16)}...`);
  console.log(`  Revision:     ${updated.terms.revision.revision_digest.slice(0, 16)}...`);
  console.log(`  Approver:     ${keyId.slice(0, 16)}...`);
  // status was recomputed by verification against the trusted approver keys.
  console.log(`  Status:       ${updated.status}`);
  console.log(`  Entries:      ${updated.approvals.length} (quorum ${updated.terms.required_approvals} distinct trusted keys)`);
  console.log(`  Expires:      ${updated.terms.expires_at}`);
}

function collect(value: string, previous: string[]): string[] {
  return [...previous, value];
}

export const approveCommand = new Command("approve")
  .description("Sign a revision-bound approval for a v2 author-signed constitution")
  .argument("<constitution>", "Path to constitution YAML file")
  .requiredOption("--private-key <path>", "Path to the approver's Ed25519 private key")
  .requiredOption(
    "--author-public-key <path>",
    "Trusted Ed25519 public key of the constitution author (obtained independently of the document)",
  )
  .option(
    "--approver-public-key <path>",
    "Trusted, eligible approver public key; repeat for each approver",
    collect,
    [],
  )
  .option("--requester <identity>", `Requester identity for a new request (default: ${DEFAULT_REQUESTER})`)
  .option("--required-approvals <n>", "Distinct trusted approvals required for a new request (default: 1)")
  .option("--expires-in-hours <n>", "Expiry window in hours for a new request (default: 72)")
  .option("--approval-file <path>", "Approval JSON sidecar path (must not alias the constitution)")
  .action(async (constitution, opts) => {
    await runApprove(constitution, opts);
  });
