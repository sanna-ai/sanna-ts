import { defineConfig } from "tsup";

export default defineConfig({
  // index.ts -> dist/index.js (`sanna`); sanna-verify.ts -> dist/sanna-verify.js
  // (`sanna-verify`, verify-only). Shared code is split into dist/chunk-*.js,
  // so the verify-only entry never loads the other command modules.
  entry: ["src/index.ts", "src/sanna-verify.ts"],
  format: ["esm"],
  clean: true,
  sourcemap: true,
  banner: {
    js: "#!/usr/bin/env node",
  },
  external: ["@sanna-ai/core", "better-sqlite3"],
});
