# Verifier-first staging (`sanna-verify`)

This is 1.6.0 release-candidate guidance and does not state that 1.6.0 is
published. Before publication, stage from the coordinator's candidate
artifacts. Steps marked *(post-publication)* apply once the registries carry
1.6.0.

Release 1.6.0 changes the receipt fingerprint and signing bytes to the spec
§3.1 UTF-8 key order. A UTF-16 discriminator keeps historical TypeScript
receipts verifiable. Every reader must verify old and new receipts before any
writer (gateway, middleware, `generate`, signer services) emits the new
format. This runbook stages the single-receipt verifier in both runtimes,
the `sanna-verify` bin in `@sanna-ai/cli` (new in 1.6.0) and the existing
`sanna-verify` console script in the Python `sanna` package. The Python
repo's `docs/deployment-tiers.md` has a short Python version.

Paths, key names and receipt IDs below are examples. Production values come
from operator configuration. The phase 3 tamper and unsigned copies live in a
scratch directory outside every receipt store and the canary directory.

## 1. Command scope and trust boundary

The TypeScript bin `dist/sanna-verify.js` loads only the `verify` command.
Its options, output and exit status match `sanna verify <file>`, and it has
no writer subcommands. The first positional argument is always the receipt
path, so a bare word such as `generate` is read as a file name. The parser
rejects unknown options and extra arguments.

With `--strict --public-key <trusted.pem>`, a receipt passes only when it is
signed, the signature verifies under that key, and the fingerprint,
content-hash, schema and status checks pass. A wrong key, tampered content,
an unsigned receipt or a missing key each exit nonzero. `--strict` validates
the complete pinned receipt schema, including its `checks_version`-specific
rules and the registered `tool_name` values. Both the short and the full
fingerprint must match exactly. `context_hash` and `output_hash` must also
match exactly, except for a supported content omission: a `hashes_only`
gateway call attributed by its `content_omission` declaration or the
verified signature, or the exact interceptor declaration. When
`extensions["com.sanna.gateway"].receipt_triad` is present, all three of its
digests must be 64 lowercase hex characters. Without `--strict`, the existing
checks are unchanged.

Both installs also ship ordinary SDK writer APIs and commands.
`@sanna-ai/core` exports `signReceipt`, `generateKeypair` and `createBundle`,
`@sanna-ai/cli` installs the general `sanna` bin, and the Python venv contains
`sanna-generate`, `sanna-keygen`, `sanna-create-bundle` and the full library.
Anyone who can start arbitrary processes against those trees can reach them.
The security boundary is the broker (§2) together with the constrained
service identity (§4).

This runbook covers single receipts. Bundles, approval chains, receipt sets
and AARM reports are separate gates (phase 4).

## 2. Fixed broker invocation

The broker runs one fixed argv per runtime, with no shell. It pins the
interpreter and the script by absolute path. The bin's `#!/usr/bin/env node`
line picks the first `node` on `PATH`, which can be a host Node even with a
scrubbed `PATH`, so the broker never runs the bin directly.

```json
["/opt/sanna-runtime/node-22/bin/node",
 "/opt/sanna-verify/ts-1.6.0/node_modules/@sanna-ai/cli/dist/sanna-verify.js",
 "/var/lib/sanna-verify/work/7f3c9a1e.json",
 "--strict", "--public-key", "/etc/sanna-verify/keys/issuer-gateway-prod.pem",
 "--format", "json"]
```

```json
["/opt/sanna-verify/py-1.6.0/venv/bin/python", "-I",
 "/opt/sanna-verify/py-1.6.0/venv/bin/sanna-verify",
 "/var/lib/sanna-verify/work/7f3c9a1e.json",
 "--strict", "--public-key", "/etc/sanna-verify/keys/issuer-gateway-prod.pem",
 "--format", "json"]
```

The venv's `python` links to a pinned base interpreter (for example under
`/opt/sanna-runtime/python-3.12`), which is root-owned and immutable as well.

The broker builds a fresh environment such as
`{"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LANG": "C.UTF-8"}` and
inherits nothing from the caller, so no `NODE_OPTIONS`, `NODE_PATH`,
`PYTHONPATH` or `PYTHONSTARTUP` reaches the verifier. Python's `-I` also
drops `PYTHON*` variables, the user site directory and the script directory
from module lookup. The broker sets a timeout and uses the work directory as
the working directory.

Each request is verify-then-use.

1. The caller sends a receipt ID. The broker API refuses any request that
   also carries arguments, flags, file names, keys, an executable or
   environment values.
2. The broker maps the ID to a file under the read-only receipt root,
   resolves the real path, and rejects paths outside the root, symlinks,
   non-regular files and oversized files.
3. It copies the bytes to a new broker-named file in
   `/var/lib/sanna-verify/work`, mode `0444`. The verifier identity can read
   that copy and cannot change it.
4. It takes the issuer's public key from root-owned operator configuration.
   A caller-chosen key would let callers verify their own signatures.
5. It runs the fixed argv on the copy. On accept it hands that same copy
   downstream and never re-reads the original.

The work directory holds only broker-named copies, so a bare writer word
names a file that is absent there. The broker never adds `--schema` (Python,
changes the verdict), `--constitution*`, `--approval-file`,
`--approver-public-key`, `--receipt-set`, `aarm` or `-o/--output`.

Accept only when the row for the runtime holds in full. Everything else is a
reject, including a signal, a timeout, empty or non-JSON stdout and a missing
field. Log warnings without parsing them into decisions.

| Runtime | Exit | stdout |
|---|---|---|
| TypeScript | `0` | one JSON object with `"valid": true` and `"signature"` in `checks_performed` |
| Python | `0` | one JSON object with `"valid": true` and `"signature_verified": true` |

The two runtimes differ elsewhere too, so brokers parse each one separately.

| | TypeScript | Python |
|---|---|---|
| `--version` | `1.6.0` | `sanna-verify 1.6.0` |
| Failure exits | `1` for every failure, including usage errors | `2` schema or usage error, `3` fingerprint, `4` consistency, `5` other, including strict failures, a missing file and invalid JSON |
| Historical TS receipt | valid with a `LEGACY_UTF16_KEY_ORDER` warning | valid with a legacy-profile warning |
| Unreadable or non-JSON receipt | stderr message and no stdout JSON | stderr message and no stdout JSON |

## 3. Building the readers

Each reader gets its own directory, built from the exact tested candidate
artifacts, pinned by lock and digest, and run on the minimum supported
runtime or later (Node 22, Python 3.10). Readers share no module resolution
with writers or with each other. Avoid global installs, `npx`, `pipx run` and
in-place upgrades. A new version goes into a new directory, and the broker
configuration switches to it.

Build on a build host from the candidate directory, which holds the
tarballs, the Python wheelhouse, `requirements.lock` and `SHA256SUMS`. The
digest of `SHA256SUMS` must equal the value the coordinator recorded for the
tested candidate. On macOS use `shasum -a 256` in place of `sha256sum`.

```sh
cd /opt/sanna-verify/artifacts/1.6.0
sha256sum SHA256SUMS        # compare with the recorded value
sha256sum -c SHA256SUMS     # every listed file must report OK
```

### TypeScript

```bash
A=/opt/sanna-verify/artifacts/1.6.0
R=/opt/sanna-verify/ts-1.6.0
NODE=/opt/sanna-runtime/node-22/bin/node
export PATH=/opt/sanna-runtime/node-22/bin:/usr/bin:/bin   # npm runs on the pinned Node

"$NODE" --version                                          # v22 or later

install -d -m 0755 "$R"
cd "$R"
cat > package.json <<EOF
{
  "name": "sanna-verify-reader",
  "private": true,
  "engines": { "node": ">=22.0.0" },
  "dependencies": {
    "@sanna-ai/cli": "file:$A/sanna-ai-cli-1.6.0.tgz",
    "@sanna-ai/core": "file:$A/sanna-ai-core-1.6.0.tgz",
    "@sanna-ai/gateway": "file:$A/sanna-ai-gateway-1.6.0.tgz"
  }
}
EOF

npm install --omit=dev --ignore-scripts --engine-strict   # once, writes package-lock.json
npm ci --omit=dev --ignore-scripts --engine-strict        # clean install from the lock
npm audit --omit=dev --audit-level=high                   # needs registry access

# Lock entries and tarball digests
"$NODE" -e '
const pkgs = require("./package-lock.json").packages
for (const [path, p] of Object.entries(pkgs))
  if (path.includes("@sanna-ai/")) console.log(path, p.version, p.resolved, p.integrity)
'
for t in core gateway cli
do
  printf 'sanna-ai-%s sha512-%s\n' "$t" \
    "$(openssl dgst -sha512 -binary "$A/sanna-ai-$t-1.6.0.tgz" | base64 | tr -d '\n')"
done
npm ls --all --omit=dev @sanna-ai/core @sanna-ai/gateway @sanna-ai/cli

"$NODE" "$R/node_modules/@sanna-ai/cli/dist/sanna-verify.js" --version   # 1.6.0
chown -R root:root "$R" && chmod -R a-w,a+rX "$R"
```

The lock must list exactly `node_modules/@sanna-ai/cli`, `core` and
`gateway`, each at `1.6.0`, resolved to the candidate tarball, with an
integrity equal to that tarball's `sha512-` line. With no nested copies, the
CLI and gateway both load this exact core. *(post-publication)* Declare the
three packages as exact `"1.6.0"` and confirm that
`npm view @sanna-ai/<name>@1.6.0 dist.integrity` matches the lock and the
tarball digest.

`--ignore-scripts` skips native postinstall builds such as `better-sqlite3`.
The verify path loads SQLite lazily and never needs it, which phase 2 confirms
for the exact artifacts. As a contract self-check, a reader built the same
way from 1.5.2 has no `dist/sanna-verify.js`, so the fixed argv exits nonzero
and the harness must record a reject.

### Python

```bash
A=/opt/sanna-verify/artifacts/1.6.0
P=/opt/sanna-verify/py-1.6.0
PY=/opt/sanna-runtime/python-3.12/bin/python3

"$PY" -I -c 'import sys
assert sys.version_info >= (3, 10), sys.version
print(sys.version)'

install -d -m 0755 "$P"
"$PY" -I -m venv "$P/venv"
install -m 0444 "$A/requirements.lock" "$P/requirements.lock"
"$P/venv/bin/python" -I -m pip install --no-index --find-links "$A/wheelhouse" \
  --only-binary :all: --require-hashes -r "$P/requirements.lock"
"$P/venv/bin/python" -I -m pip check

# Installed set equals the lock, and sanna resolves inside this venv
diff <("$P/venv/bin/python" -I -m pip freeze | tr 'A-Z_' 'a-z-' | sort) \
     <(grep -Eo '^[A-Za-z0-9._-]+==[^ \\]+' "$P/requirements.lock" | tr 'A-Z_' 'a-z-' | sort)
"$P/venv/bin/python" -I -c 'import importlib.metadata as m, sanna
print(m.version("sanna"), sanna.__file__)'                    # 1.6.0, under $P/venv

"$P/venv/bin/python" -I "$P/venv/bin/sanna-verify" --version   # sanna-verify 1.6.0
chown -R root:root "$P" && chmod -R a-w,a+rX "$P"
```

`requirements.lock` pins every runtime dependency with `==` and
`--hash=sha256:...`. Before publication its sanna line is
`sanna==1.6.0 --hash=sha256:<candidate wheel digest from SHA256SUMS>`, which
pip resolves from the local wheelhouse only. *(post-publication)* Drop
`--no-index --find-links` and pin the PyPI wheel digest.

## 4. Service isolation

| Control | Requirement |
|---|---|
| Identity | A dedicated non-login account such as `sanna-verify`, separate from every writer and signer identity. |
| Install trees | The reader directories and `/opt/sanna-runtime` are root-owned and read-only. The identity and its sandbox profile need read access to the interpreter, the script and every module it loads, since Node and Python read module files at runtime. Nothing writable sits on module lookup. |
| Receipts | Read-only access to the receipt store and canary directory, with no write, rename or delete. Only the broker writes the work directory. |
| Public keys | `/etc/sanna-verify/keys/*.pem` are root-owned, mode `0444`, mapped to issuers by operators. |
| Credentials | No signing keys, `~/.sanna/keys`, registry tokens or cloud credentials on the host or reachable by the identity. |
| Callers | Callers reach the reader only through the broker API. They get no shell, interpreter, package manager or access to the install trees. |
| Network | The verify path is offline. Deny egress where the platform allows. |
| Writers | Writers never share a reader's directory, lock, `node_modules` or venv. Upgrading one side leaves the other untouched. |

## 5. Canaries

Canaries are public material only. Keep them in a read-only staging canary
directory outside the repositories. Never regenerate, re-sign or rewrite
them. Record each file's sha256 before and after every run, and keep every
signer public key for as long as its receipts may need verifying.

| Canary | Source | Expected |
|---|---|---|
| C1 historical TS full-content signed receipt (UTF-16 key order) | `sanna/tests/fixtures/historical-ts-unicode-full-receipt.json` (sha256 `8ba36bd075e515d28d195b0d641b08a6c19ba54a07a65cefb3898260866cfb32`) with `sanna/tests/.test_keys/historical-ts-unicode.pub` | accepted by both runtimes with the legacy-order warning |
| C2 new signed Python receipt (§3.1 UTF-8 order) | supplied by the coordinator outside the repos, with its public key | accepted by both runtimes |
| C3 new signed TS receipt (§3.1 UTF-8 order) | supplied by the coordinator outside the repos, with its public key | accepted by both runtimes |

## 6. Ordered runbook

Run the phases in order and record each exit criterion before starting the
next phase.

**Phase 0. Freeze inputs.** Record the `SHA256SUMS` digest and the commit
each artifact was built from. Place C1–C3 and their public keys in the canary
directory and record their digests. Confirm that no writer has been upgraded
anywhere.

**Phase 1. Build the readers.** Build both readers as in §3 and apply §4. As
the service identity, confirm that writing to the receipt store fails, that
no private key or credential is readable, and that the install trees are
readable and unwritable. Exit when both readers report 1.6.0 through the
pinned interpreters and every digest, lock and permission check passes.

**Phase 2. Positive canaries.** Through the broker, verify C1, C2 and C3 with
each runtime, each under its own signer key. Exit when every run meets the
§2 acceptance row, C1 shows the legacy-order warning, and the canary digests
are unchanged.

**Phase 3. Negative cases.** Each case must be a reject under the §2 rule.

1. **Wrong key.** Verify C1 under C2's public key.
2. **Tampered copy.** Change one character of an `outputs` value in a
   scratch copy of C3.
3. **Unsigned copy.** Remove `receipt_signature` from a scratch copy of C3.
4. **Missing issuer key.** The broker refuses to run.
5. **Caller-supplied input.** A broker request that carries arguments,
   flags, a file name, a key, an executable or environment values is refused.
6. **Writer-style tails.** In an empty scratch directory, run each pinned
   interpreter and script with `generate trace.json --output out.json`,
   `keygen -o keys` and `bundle-create --receipt r.json --output b.zip`.
   Each exits nonzero and creates no files.

Exit when every case is rejected and no canary or receipt-store file is
created or modified.

**Phase 4. Inventory the consuming boundaries.** List every reader in scope,
including CLI users, services, bundle consumers and offline auditors. Record
each one's runtime, version, install directory, gate and phase 1–3 results.
Every single-receipt reader passes phases 1–3 with its own pinned install.
Bundle, approval-chain, receipt-set and AARM consumers each need their own
fixed template and a fresh isolated acceptance run. That run uses historical
and new signed material in the gate's own format, from real signers, with
matching negative cases. Evidence from this runbook does not carry over to
those gates.

**Phase 5. Production acceptance.** Repeat phases 1–3 on the production
reader hosts with production permissions, broker and key configuration, and
record the results per boundary in the phase 4 inventory. Staging results
count as rehearsal only.

**Phase 6. Writer switch.** Writers stay on hold until every in-scope
boundary has production evidence that it accepts C1 (the original historical
TS full-content signed receipt), C2 and C3 and rejects the phase 3 cases. The
writer rollout is its own change.

### Rollback

1. **Stop new writers first.** Stop or roll back 1.6.0 writers before
   touching any reader.
2. **Keep the dual-format readers.** The 1.6.0 readers stay in service while
   1.6.0 receipts can still arrive from queues, retries, archives, backups or
   replication. Rolling readers back early turns valid receipts into rejects.
3. **Restore writers from the preserved older environment.** A 1.6.0
   directory is never downgraded in place.
4. **Limit the old reader.** Use it only for receipts known to predate the
   cutover, or once no new-format receipt can reappear.
5. **Keep receipts as written.** Never rewrite or re-sign receipts to suit an
   older reader. Keep the original bytes and the signer public keys.
