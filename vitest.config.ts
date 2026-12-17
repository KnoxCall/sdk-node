import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    // In the KnoxCall monorepo, the monorepo's test egress refusal (row 3-580);
    // in a standalone checkout of this package it installs nothing. See the file.
    setupFiles: ["./test/egress-setup.mjs"],
    environment: "node",
    // See the root vitest.config.ts: vitest's 5s default is a wall-clock bound
    // that measures the runner, not the code. 30s matches every other config in
    // the repo; no assertion is relaxed, only the hang-detector moves.
    // Guard: tests/coverage/vitest-timeout-parity-coverage.test.ts.
    testTimeout: 30_000,
    hookTimeout: 30_000,
  },
});
