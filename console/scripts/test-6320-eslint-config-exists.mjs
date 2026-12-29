// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the console must keep an eslint config file so linting
// stays on. Removing console/eslint.config.js fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const config = path.join(root, 'eslint.config.js');

assert.ok(
  fs.existsSync(config),
  'console/eslint.config.js must exist so the console lint config stays in place',
);

assert.ok(
  fs.statSync(config).isFile(),
  'console/eslint.config.js must be a file, not a directory',
);

console.log('test-6320-eslint-config-exists: PASS');
