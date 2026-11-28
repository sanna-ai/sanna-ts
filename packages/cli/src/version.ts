import { createRequire } from "node:module";

// Runtime package version of the installed @sanna-ai/cli artifact. Resolved
// from the package root relative to the built module (dist/*.js ->
// ../package.json), matching how the general `sanna` entry reads it.
const require = createRequire(import.meta.url);
export const version: string = (require("../package.json") as { version: string }).version;
