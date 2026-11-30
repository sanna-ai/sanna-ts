/**
 * `sanna-verify` — dedicated single-receipt verifier bin.
 *
 * Exposes only the existing `verify` command (same options, same
 * `runVerify` implementation, same output and exit status as
 * `sanna verify <file>`) as the root program of a separate executable, so a
 * reader can be invoked without the general `sanna` dispatcher. This entry
 * imports only the verify command and the runtime version, so it has no
 * generate, sign, keygen, bundle-create, gateway, approve or other writer
 * subcommand. The first positional argument is always the receipt path. A
 * word such as `generate` is read as a file name and is verified like any
 * other receipt file. The parser rejects unknown options and extra
 * arguments with a nonzero exit.
 *
 * The boundary is command-level only. The installed package and its
 * @sanna-ai/core and @sanna-ai/gateway dependencies still ship writer APIs
 * and the general `sanna` bin. A caller who can run arbitrary processes or
 * interpreters is outside this bin's control. Isolation comes from the
 * broker and the service identity in docs/verifier-first-staging.md.
 *
 * The verify command object is configured here in place. That is safe
 * because this entry runs in its own process; the general `sanna` program
 * (src/index.ts) is a separate entry and is not affected.
 */
import { verifyCommand } from "./commands/verify.js";
import { version } from "./version.js";

const program = verifyCommand
  .name("sanna-verify")
  .version(version)
  // Explicit (also Commander >=13 defaults): reject anything that is not
  // exactly one receipt path plus the verify options.
  .allowExcessArguments(false)
  .allowUnknownOption(false);

program.parseAsync(process.argv).catch((err: unknown) => {
  console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
});
