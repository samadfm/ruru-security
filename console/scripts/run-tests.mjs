// SPDX-License-Identifier: AGPL-3.0-only
// Runs every console contract test listed in test-list.mjs, one process each.
// A single runner keeps the npm test command short so it never hits the Windows
// command line length limit, and it stops at the first failing test.
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { tests } from './test-list.mjs';

const dir = import.meta.dirname;
for (const name of tests) {
  const result = spawnSync(process.execPath, [join(dir, name)], { stdio: 'inherit' });
  if (result.status !== 0) {
    console.error('FAILED: ' + name);
    process.exit(result.status === null ? 1 : result.status);
  }
}
console.log('All ' + tests.length + ' console contract tests passed.');
