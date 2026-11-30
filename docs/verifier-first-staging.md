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
repo's `docs/deployment-tiers.md` has a short Python summary and uses §3
below as its installation recipe.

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
`/opt/sanna-runtime/python-3.10`), which is root-owned and immutable as well.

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
| Receipt `timestamp` | rejected when more than 5 minutes ahead of the reader host's clock or earlier than 2024-01-01 (existing behavior) | no clock check |

The TypeScript timestamp window predates 1.6.0 and depends on the reader
host's clock. Keep reader clocks synchronized. A receipt rejected only for
its timestamp is still a reject. Investigate it, and never re-sign it.

## 3. Building the readers

This section is the one installation recipe for the 1.6.0 handoff. The
Python repo's `docs/deployment-tiers.md` points here. It installs the exact
delivered artifacts with the delivered locks. The target is a macOS arm64
host with Node 22 and CPython 3.10, the runtimes and platform that the
delivered lock and wheels target. Each reader gets its own new directory.
Readers share no module resolution with writers or with each other. Avoid
global installs, `npx`, `pipx run`, `npm install` and in-place upgrades.
`npm install` writes a new lock and permits dependency drift even when the
Sanna archives match. A new version goes into a new directory, and the
broker configuration switches to it. The previous reader directories stay
unchanged until rollback (§6) no longer needs them.

The handoff delivers this layout:

```text
artifacts/
├── SHA256SUMS            manifest of every other delivered file
├── typescript/
│   ├── package.json
│   ├── package-lock.json
│   ├── SHA256SUMS
│   └── the three Sanna archives (cli, core, gateway), *.tgz
└── python/
    ├── requirements.lock
    ├── metadata.json
    ├── wheelhouse/       CPython 3.10 macOS arm64 wheels
    └── …
```

The SHA-256 of the top-level `artifacts/SHA256SUMS` is an operator input.
Take it from the coordinator's trusted handoff for this candidate, never
from the artifact tree, a repository or this document. §3.1–3.3 run as an
unprivileged build account without `sudo`, so they can be rehearsed in a
fresh staging directory from any relocated copy of the handoff. Only the
deployment steps in §3.4 use `sudo`. The handoff, staging, record and reader
paths are arbitrary absolute paths and may contain spaces. Keep them outside
every writer and receipt directory. The commands use the macOS tools
`shasum`, `stat -f`, BSD `find`/`chown` and the `wheel` group, and run under
`/bin/bash`.

### 3.1 Session, inputs and writer baseline

Start a clean shell so that no `NODE_*`, `npm_config_*`, `PIP_*` or
`PYTHON*` variable from the operator's environment reaches npm or pip.

```bash
env -i HOME="$HOME" PATH=/usr/bin:/bin:/usr/sbin:/sbin /bin/bash --noprofile --norc
```

```bash
set -eo pipefail
umask 022

HANDOFF='/path/to/handoff'            # directory that contains artifacts/
MANIFEST_SHA256='…'                   # from the trusted handoff
STAGE='/path/to/new staging dir'      # must not exist yet
REC='/path/to/new install records'    # must not exist yet; kept with the phase records
R="$STAGE/ts-1.6.0"                   # TypeScript reader; at deployment the final path (§3.4)
P="$STAGE/py-1.6.0"                   # Python reader; at deployment the final path (§3.4)
NPM_CACHE="$HOME/.npm"                # npm cache; for an offline install, one already populated (§3.2)
# Writers on this host, from the phase 0 inventory (§6). List every one.
# ( none ) records that the host has none of that kind. An empty list fails.
WRITER_NODE_DIRS=( '/path/to/writer project' )        # directories holding package-lock.json
WRITER_PYTHONS=( '/path/to/writer venv/bin/python' )  # writer interpreters

NODE_HOME=/opt/sanna-runtime/node-22
NODE="$NODE_HOME/bin/node"
PYBASE=/opt/sanna-runtime/python-3.10/bin/python3.10
A="$STAGE/artifacts"
export PATH="$NODE_HOME/bin:/usr/bin:/bin:/usr/sbin:/sbin"   # npm runs on the pinned Node
export npm_config_userconfig=/dev/null PIP_CONFIG_FILE=/dev/null
test "$(command -v npm)" = "$NODE_HOME/bin/npm"

printf '%s\n' "$MANIFEST_SHA256" | grep -Eqx '[0-9a-f]{64}'  # a digest was supplied
test ! -e "$STAGE"
test ! -e "$REC"
mkdir "$STAGE"
mkdir -p "$REC"

# Copy, then verify the copy that will be installed
cp -R "$HANDOFF/artifacts" "$A"
cd "$A"
test -z "$(find . -type l)"                                         # no symbolic links
test "$(shasum -a 256 < SHA256SUMS | awk '{print $1}')" = "$MANIFEST_SHA256"
shasum -a 256 -c SHA256SUMS                                         # every line reports OK
find . -type f ! -path ./SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort > "$REC/delivered-files.txt"
sed -E 's/^[0-9a-f]{64} [ *]//; s|^\./||' SHA256SUMS | LC_ALL=C sort > "$REC/listed-files.txt"
diff "$REC/listed-files.txt" "$REC/delivered-files.txt"            # nothing unlisted or missing
chmod -R a-w "$A"

# New, empty reader directories (created here when staging, by §3.4 at deployment)
mkdir -p "$R" "$P"
test -z "$(find "$R" "$P" -mindepth 1)"

# Writer graph. Reads only. Fails unless every listed writer yields its lock
# digest and a dependency listing that includes Sanna.
writer_graph() {
  local w out
  if [ "${#WRITER_NODE_DIRS[@]}" -eq 0 ] || [ "${#WRITER_PYTHONS[@]}" -eq 0 ]; then
    echo 'writer inventory is empty; list the writers or ( none )' >&2; return 1
  fi
  if [ "${WRITER_NODE_DIRS[*]}" = none ]; then
    echo '## npm writers: none'
  else
    for w in "${WRITER_NODE_DIRS[@]}"; do
      printf '## npm %s\n' "$w"
      shasum -a 256 "$w/package-lock.json" || return 1
      out=$(cd "$w" && npm ls --all --long --parseable) || return 1
      grep -q '/node_modules/@sanna-ai/' <<<"$out" || { echo "no @sanna-ai package: $w" >&2; return 1; }
      printf '%s\n' "$out"
    done
  fi
  if [ "${WRITER_PYTHONS[*]}" = none ]; then
    echo '## python writers: none'
  else
    for w in "${WRITER_PYTHONS[@]}"; do
      printf '## python %s\n' "$w"
      "$w" -I -c 'import importlib.metadata as m; print("sanna", m.version("sanna"))' || return 1
      "$w" -I -m pip freeze --all || return 1
    done
  fi
}
# Save the exact inventory and definition for the later comparisons (§3.4)
{ declare -p PATH npm_config_userconfig WRITER_NODE_DIRS WRITER_PYTHONS; declare -f writer_graph; } \
  > "$REC/writer-graph.sh"
writer_graph > "$REC/writer-graph-before.txt"
```

The manifest check fails closed. Every delivered file, including
`typescript/SHA256SUMS`, must be listed and report `OK`, and no unlisted
file may be present. A Finder `.DS_Store` or similar addition therefore
fails the check. Copy the handoff again rather than editing the manifest.
Only the verified, now read-only copy under `$A` is used below.

The writer capture also fails closed. A missing lock, a failing `npm ls` or
`pip`, or a writer without Sanna stops the session. Correct the inventory or
escalate to the writer's owner. Never drop a writer, mask the failure or
change a writer to make the capture pass.

### 3.2 TypeScript reader

```bash
"$NODE" -e 'if (process.versions.node.split(".")[0] !== "22" ||
  process.platform !== "darwin" || process.arch !== "arm64") {
  console.error(process.version, process.platform, process.arch); process.exit(1) }'

# npm ci with the delivered package.json, lock and archives together in the reader directory
cp "$A/typescript/package.json" "$A/typescript/package-lock.json" "$A"/typescript/*.tgz "$R/"
cd "$R"
npm ci --omit=dev --ignore-scripts --engine-strict --no-audit --no-fund --cache "$NPM_CACHE"
```

This uses registry packages already in `$NPM_CACHE` and fetches the rest.
npm checks every package, cached or fetched, against the lock's `integrity`
value. Without registry access, point `NPM_CACHE` at a cache that already
holds every registry package in the delivered lock and run this instead of
the command above. A missing package then fails the install instead of
reaching the network.

```bash
npm ci --offline --omit=dev --ignore-scripts --engine-strict --no-audit --no-fund --cache "$NPM_CACHE"
```

```bash
# The installed copies are the delivered bytes, and npm ci left them unchanged
for f in "$A"/typescript/*; do
  case "${f##*/}" in SHA256SUMS) continue ;; esac
  cmp "$f" "$R/${f##*/}"
done

# The installed tree is the delivered lock's graph
npm ls --all --omit=dev        # exit 0: nothing missing, extraneous or invalid
"$NODE" -e '
const fs = require("fs");
const pkgs = require("./package-lock.json").packages;
let bad = 0;
for (const [p, e] of Object.entries(pkgs)) {
  if (p === "" || e.dev || e.link) continue;
  if (!fs.existsSync(p + "/package.json")) {
    if (!e.optional) { console.error("missing", p); bad = 1; }
    continue;
  }
  const v = JSON.parse(fs.readFileSync(p + "/package.json", "utf8")).version;
  if (v !== e.version) { console.error("version", p, v, e.version); bad = 1; }
  if (p.includes("@sanna-ai/")) console.log(p, e.version, e.resolved, e.integrity);
}
process.exit(bad);'
for t in "$A"/typescript/*.tgz; do
  printf '%s sha512-%s\n' "${t##*/}" \
    "$(openssl dgst -sha512 -binary "$t" | base64 | tr -d '\n')"
done
npm ls --all --omit=dev --long --parseable > "$REC/reader-ts-graph.txt"

test "$("$NODE" "$R/node_modules/@sanna-ai/cli/dist/sanna-verify.js" --version)" = 1.6.0
```

The lock must list exactly `node_modules/@sanna-ai/cli`, `core` and
`gateway`, each at `1.6.0`, resolved to the copied archive, with an
integrity equal to that archive's `sha512-` line. With no nested copies, the
CLI and gateway both load this exact core. *(post-publication)* Use a
package.json and lock that declare the three packages as exact `"1.6.0"`,
and confirm that `npm view @sanna-ai/<name>@1.6.0 dist.integrity` matches
the lock and the tarball digest.

`--ignore-scripts` skips native postinstall builds such as `better-sqlite3`.
The verify path loads SQLite lazily and never needs it, which phase 2 confirms
for the exact artifacts. As a contract self-check, a reader built the same
way from 1.5.2 has no `dist/sanna-verify.js`, so the fixed argv exits nonzero
and the harness must record a reject.

### 3.3 Python reader

```bash
"$PYBASE" -I -c 'import platform, sys
assert sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 10), sys.version
assert sys.platform == "darwin" and platform.machine() == "arm64", platform.platform()
print(sys.version)'

"$PYBASE" -I -m venv "$P/venv"
cp "$A/python/requirements.lock" "$P/requirements.lock"
"$P/venv/bin/python" -I -m pip install --disable-pip-version-check --no-cache-dir \
  --no-index --find-links "$A/python/wheelhouse" --only-binary :all: \
  --no-deps --require-hashes -r "$P/requirements.lock"
"$P/venv/bin/python" -I -m pip check
cmp "$A/python/requirements.lock" "$P/requirements.lock"

# Installed set equals the lock, and sanna resolves inside this venv
diff <("$P/venv/bin/python" -I -m pip freeze | tr 'A-Z_' 'a-z-' | LC_ALL=C sort) \
     <(grep -Eo '^[A-Za-z0-9._-]+==[^ \\]+' "$P/requirements.lock" | tr 'A-Z_' 'a-z-' | LC_ALL=C sort)
"$P/venv/bin/python" -I -c 'import importlib.metadata as m, sanna, sys
assert sanna.__file__.startswith(sys.prefix), sanna.__file__
print(m.version("sanna"), sanna.__file__)'                    # 1.6.0, under $P/venv
"$P/venv/bin/python" -I -m pip freeze --all > "$REC/reader-py-graph.txt"

test "$("$P/venv/bin/python" -I "$P/venv/bin/sanna-verify" --version)" = "sanna-verify 1.6.0"
```

`requirements.lock` pins every runtime dependency with `==` and
`--hash=sha256:...`. Before publication its sanna line is
`sanna==1.6.0 --hash=sha256:<candidate wheel digest>`, which pip resolves
from `python/wheelhouse` only. `--no-deps` installs exactly the locked set,
and `pip check` then confirms that the set is complete. *(post-publication)*
Drop `--no-index --find-links` and pin the PyPI wheel digest.

### 3.4 Writer comparison and deployment

Every install, staged or deployed, ends with the unprivileged writer
comparison. A staging rehearsal stops after it.

```bash
writer_graph > "$REC/writer-graph-after-install.txt"
cmp "$REC/writer-graph-before.txt" "$REC/writer-graph-after-install.txt"
```

**Deployment (real adoption only).** Deployment installs directly into the
final paths that the §2 argv names, with the same commands. Before §3.1, run
this as the build account (or substitute its user and group) to create them
empty and owned by that account:

```bash
R=/opt/sanna-verify/ts-1.6.0 P=/opt/sanna-verify/py-1.6.0
[ ! -e "$R" ] && [ ! -e "$P" ] && sudo install -d -o "$(id -un)" -g "$(id -gn)" -m 0755 "$R" "$P"
```

Run §3.1–3.3 with `R` and `P` set to those paths and a new `STAGE` and
`REC`, then the comparison above. Then make the trees root-owned and
read-only (§4). On macOS root's group is `wheel`. `-h` changes the ownership
of symbolic links such as `venv/bin/python` and `node_modules/.bin/*`
without following them into the pinned runtime.

```bash
sudo chown -R -h root:wheel "$R" "$P"
sudo chmod -R a-w,a+rX "$R" "$P"
test -z "$(find "$R" "$P" \( ! -user root -o \( ! -type l \
  \( -perm -0200 -o -perm -0020 -o -perm -0002 \) \) \) -print)"
stat -f '%Su:%Sg %Sp %N' "$R" "$P" "$P/venv/bin/sanna-verify" \
  "$R/node_modules/@sanna-ai/cli/dist/sanna-verify.js"

# As the dedicated service identity (§4): readers run, nothing they touch is writable
SVC=sanna-verify
RECEIPTS='/path/to/receipt store'
test "$SVC" != "$(id -un)"
test "$(sudo -u "$SVC" "$NODE" "$R/node_modules/@sanna-ai/cli/dist/sanna-verify.js" --version)" = 1.6.0
test "$(sudo -u "$SVC" "$P/venv/bin/python" -I "$P/venv/bin/sanna-verify" --version)" = "sanna-verify 1.6.0"
sudo -u "$SVC" /bin/sh -c 'for d do test ! -w "$d" || { echo "writable: $d" >&2; exit 1; }; done' sh \
  "$R" "$P" "$NODE_HOME" "${PYBASE%/bin/*}" "$RECEIPTS" /etc/sanna-verify/keys
```

At real adoption also confirm, on each production reader host, the checks
that a staging rehearsal cannot show:

- The service identity can read no signing key, `~/.sanna/keys`, registry
  token or cloud credential (§4).
- The boundary's actual downstream consumer receives the broker's verified
  copy (phase 2).
- After phase 1 passes, switch the broker configuration to the new
  directories with the §2 argv unchanged. Then compare the writer graph again
  in a shell started as in §3.1, using the saved inventory and definition:

```bash
. "$REC/writer-graph.sh"
writer_graph > "$REC/writer-graph-after-switch.txt"
cmp "$REC/writer-graph-before.txt" "$REC/writer-graph-after-switch.txt"
```

Any difference after installation or the switch means a reader change
touched a writer. Stop and treat it as a failed phase. Keep the verified
staging copy and `$REC` with the phase records. Nothing here deletes them.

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

Canaries are portable. Reader hosts need no repository checkout. Copy each
canary and its public key into the canary directory unchanged, check C1
against the digest above, check C2 and C3 against the digests supplied with
the coordinator's handoff, and record every key's digest with
`shasum -a 256`. The timestamp of each canary must fall inside the
TypeScript clock window (§2) on the reader hosts.

## 6. Ordered runbook

Run the phases in order and record each exit criterion before starting the
next phase.

**Phase 0. Freeze inputs.** Take the top-level `artifacts/SHA256SUMS`
digest from the coordinator's trusted handoff and record it with the commit
each artifact was built from. Place C1–C3 and their public keys in the canary
directory and record their digests. Inventory the writers on every reader
host: each Node project whose lock includes `@sanna-ai/*` and each Python
interpreter whose environment includes `sanna`, covering gateways,
middleware, `generate` callers and signer services. Record the locations, or
record explicitly that a host has none of a kind. These lists feed
`WRITER_NODE_DIRS` and `WRITER_PYTHONS` (§3.1). Confirm that no writer has
been upgraded anywhere, and record the writer graph baseline (§3.1).

**Phase 1. Build the readers.** Build both readers as in §3 and apply §4. As
the service identity, confirm that writing to the receipt store fails, that
no private key or credential is readable, and that the install trees are
readable and unwritable. Exit when both readers report 1.6.0 through the
pinned interpreters, every digest, lock and permission check passes, and
the writer graph after installation equals the baseline.

**Phase 2. Positive canaries.** Through the broker, verify C1, C2 and C3 with
each runtime, each under its own signer key. The broker runs the exact §2
argv as the service identity, never a hand-typed variant. For each accept,
the broker records the SHA-256 of its work copy before running the verifier
and hands that same copy to the boundary's actual downstream consumer. The
consumer computes the SHA-256 of the bytes it received. That digest must
equal both the broker's recorded digest and the canary's recorded digest.
Hashing the broker's own copy twice does not show what the consumer received.
Exit when every run meets the §2 acceptance row, C1 shows the legacy-order
warning, every consumer digest matches, and the canary digests are
unchanged.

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
count as rehearsal only. After each broker switch, the writer graph must
still equal its baseline (§3.4).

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
