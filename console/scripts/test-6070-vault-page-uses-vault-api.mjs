// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const vaultPageSrc = fs.readFileSync(
  path.join(root, 'src/pages/VaultPage.svelte'),
  'utf8'
);

assert.match(vaultPageSrc, /ruruApi/, 'VaultPage references the ruruApi object');
assert.match(vaultPageSrc, /ruruApi\./, 'VaultPage calls methods on the ruruApi object');

console.log('test-6070-vault-page-uses-vault-api: PASS');
