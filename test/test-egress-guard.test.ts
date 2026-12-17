// This package's setup installs the KnoxCall monorepo's test egress refusal (row 3-580).
//
// vitest.config.ts lists ./test/egress-setup.mjs in setupFiles. In the monorepo
// that setup installs the socket guard, the resolver tripwire and the carriage
// into children and threads, and publishes the monorepo's shared meta-suite
// (tests/helpers/egress-tier-meta.cjs), which this file runs. In the public
// mirror (this folder alone) the setup publishes `null` and this file skips. If
// nothing is published at all, the config stopped loading the setup, and this
// file fails rather than skipping.
import { describe, expect, it } from 'vitest';

interface TierSuite {
  defineTierEgressRefusalSuite(vitest: { describe: typeof describe; it: typeof it; expect: typeof expect }, tier: string): void;
}

const suite = (globalThis as Record<symbol, unknown>)[Symbol.for('knoxcall.tests.egress-tier-suite')] as
  | TierSuite
  | null
  | undefined;

if (suite) {
  suite.defineTierEgressRefusalSuite({ describe, it, expect }, 'sdk/knoxcall-node');
} else if (suite === null) {
  describe.skip('sdk/knoxcall-node: the test egress refusal (row 3-580) is the KnoxCall monorepo\'s', () => {
    it('runs only inside the monorepo', () => {});
  });
} else {
  it('sdk/knoxcall-node: its setup installs the test egress refusal (row 3-580)', () => {
    throw new Error(
      'sdk/knoxcall-node/vitest.config.ts did not load ./test/egress-setup.mjs, so a test in this package can reach a live host or resolver.',
    );
  });
}
