# @sanna-ai/cli

This package provides the general `sanna` CLI and the
`sanna-verify` command for single-receipt verification in 1.6.0.

## Install the 1.6.0 receipt reader

Use Node.js 22.0.0 or later. The locked reader install was tested with
Node.js 22.0.0 on macOS arm64. Download the
[1.6.0 verifier archive](https://github.com/sanna-ai/sanna/releases/download/v1.6.0/sanna-governance-verifiers-1.6.0.tar.gz).
Compare the archive's SHA-256 digest with the digest on the GitHub release
page before extracting it. Compare the extracted `artifacts/SHA256SUMS` digest
with the manifest digest in the trusted release handoff. Then use the verified
manifest to check the extracted files. Follow the
[reader staging runbook](https://github.com/sanna-ai/sanna-ts/blob/98b009a7b273b98ecc99636c450f31024648d79f/docs/verifier-first-staging.md)
to install the locked dependencies with `npm ci` in a new reader directory.

## Verify a signed receipt file

For a local check, add the reader directory's `node_modules/.bin` to `PATH`.
Use an independently trusted Ed25519 public key for the receipt issuer.

```bash
sanna-verify receipt.json --strict --public-key issuer.pub --format json
```

Accept the result only when the process exits with code `0` and stdout
contains one JSON object with `"valid": true` and `"signature"` in
`checks_performed`. Failure exits nonzero. An unreadable file or invalid JSON
can produce an error on stderr with no JSON on stdout. The reader supports
both current receipts and historical TypeScript receipts. It reports
`LEGACY_UTF16_KEY_ORDER` when it verifies a receipt using the historical order.

## Use the general CLI

Use `sanna --help` to list commands. The general CLI includes writer commands
such as `sanna generate` and `sanna sign`. See the
[Sanna CLI command reference](https://github.com/sanna-ai/sanna-ts#cli-reference).
For service use of `sanna-verify`, follow the broker and service identity
instructions in the [reader staging runbook](https://github.com/sanna-ai/sanna-ts/blob/98b009a7b273b98ecc99636c450f31024648d79f/docs/verifier-first-staging.md).

## License

[AGPL-3.0-only](https://github.com/sanna-ai/sanna-ts/blob/98b009a7b273b98ecc99636c450f31024648d79f/LICENSE).
