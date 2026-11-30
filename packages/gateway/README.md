# @sanna-ai/gateway

The gateway evaluates policy before forwarding Model Context Protocol (MCP)
tool calls and generates governance receipts.

## Start the gateway

Use the general CLI with a positional configuration path.

```bash
sanna gateway gateway.yaml
```

Use `--config` with the gateway executable.

```bash
sanna-gateway --config gateway.yaml
```

See the [gateway configuration example](https://github.com/sanna-ai/sanna-ts#run-the-mcp-enforcement-gateway).
Keep the writer on its current version until the rollout's receipt readers
accept both historical and 1.6.0 receipts. Use the
[locked 1.6.0 reader](https://github.com/sanna-ai/sanna-ts#install-and-test-the-160-receipt-reader) for that verification.

## Policy authentication at startup

In `enforcement.mode: enforced` (the default), the gateway refuses to start,
before creating any receipt store or connecting any downstream, unless the
constitution has a `constitution_sig_v2` author signature that verifies under
the operator-configured `constitution.public_key_path`:

```bash
sanna sign constitution.yaml --private-key author-private.pem
```

```yaml
gateway:
  constitution:
    path: ./constitution.yaml
    public_key_path: ./author-public.pem     # trusted author key (required when enforced)
    signing_key_path: ./gateway-private.pem  # receipt signing key (optional)
  enforcement:
    mode: enforced
```

A `public_key_path` that cannot be read or is not an Ed25519 public key is a
startup error in every mode.

**Migrating:** sign unsigned constitutions as above and configure
`public_key_path`. Re-sign legacy `constitution_sig_v1` constitutions with
`sanna sign` (v1 covers a narrower form, so it cannot authenticate the exact
active revision). v1 signatures and historical receipts still verify. Until
then, set `enforcement.mode: advisory` or `permissive` explicitly. Those
modes start anyway, print a `WARNING`, and record the result in each receipt's
`constitution_ref.signature_verified`: `"no_signature"`, `null` (no key
configured), `false` (did not verify), or `true` (with the signed `scheme`).

## License

[AGPL-3.0-only](https://github.com/sanna-ai/sanna-ts/blob/98b009a7b273b98ecc99636c450f31024648d79f/LICENSE).
