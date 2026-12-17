// The KnoxCall monorepo's test egress refusal, for this package's tests (row 3-580).
//
// In the monorepo, every test runner installs the RC1-46 socket guard, the
// 3-1498 resolver tripwire and the 3-1531 carriage into children and threads,
// so no test can reach a live host or a live resolver; this package's vitest is
// one of those runners. It runs its own vitest (its own lockfile), so the hooks
// below are its own, handed to the monorepo's composition
// (installVitestEgressGuards in tests/helpers/egress-guards.cjs, three levels up).
//
// The public mirror of this package is this folder alone, with no monorepo
// three levels up: there this file installs nothing and publishes `null`, and
// test/test-egress-guard.test.ts skips. In the monorepo the files it loads
// cannot move without tests/coverage/test-tier-egress-coverage.test.ts failing,
// so the monorepo can never take the mirror's branch.
import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, afterEach } from 'vitest';

// Paths, not `new URL(...)`: under a jsdom environment the global URL is
// jsdom's, which node's fileURLToPath refuses.
const HERE = dirname(fileURLToPath(import.meta.url));
const MONOREPO_GUARDS = resolve(HERE, '../../../tests/helpers/egress-guards.cjs');
const MONOREPO_SUITE = resolve(HERE, '../../../tests/helpers/egress-tier-meta.cjs');
const SUITE = Symbol.for('knoxcall.tests.egress-tier-suite');

if (existsSync(MONOREPO_GUARDS)) {
  const requireHere = createRequire(import.meta.url);
  requireHere(MONOREPO_GUARDS).installVitestEgressGuards({
    afterEach,
    afterAll,
    testFile: globalThis.__vitest_worker__?.filepath,
  });
  globalThis[SUITE] = requireHere(MONOREPO_SUITE);
} else {
  globalThis[SUITE] = null;
}
