// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the console ships a lock file so dependency installs are
// reproducible. Fails if console/package-lock.json is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const lockFile = path.join(root, 'package-lock.json');

assert.ok(
  fs.existsSync(lockFile),
  'console/package-lock.json must exist so dependency installs are reproducible'
);

console.log('console/package-lock.json exists.');
