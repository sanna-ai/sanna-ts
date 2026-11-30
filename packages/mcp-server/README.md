# @sanna-ai/mcp-server

This package exposes Sanna governance tools over Model Context Protocol (MCP)
standard input and output. Tools include generation and verification of
receipts.

## Start the MCP server

Configure the MCP client to launch `sanna-mcp-server`. To see the supported
configuration options, run the following command.

```bash
sanna-mcp-server --help
```

To verify receipt files during the 1.6.0 rollout, use the separate
[locked 1.6.0 reader](https://github.com/sanna-ai/sanna-ts#install-and-test-the-160-receipt-reader). The reader archive includes the CLI, core,
and gateway packages.

## License

[AGPL-3.0-only](https://github.com/sanna-ai/sanna-ts/blob/98b009a7b273b98ecc99636c450f31024648d79f/LICENSE).
