// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: Topbar.svelte must keep the SPDX licence comment as its first line.
// Fails if the comment is removed, moved to another line or changed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'lib', 'ui', 'Topbar.svelte');
const content = fs.readFileSync(file, 'utf8');
const firstLine = content.split(/\r?\n/)[0];

assert.strictEqual(
  firstLine,
  '<!-- SPDX-License-Identifier: AGPL-3.0-only -->',
  'Topbar.svelte first line must be the SPDX licence comment',
);

console.log('test-6160-topbar-spdx: PASS - Topbar.svelte keeps the SPDX comment as its first line.');
