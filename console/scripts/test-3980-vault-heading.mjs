// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: VaultPage.svelte renders the "Password Vault" heading.
// Fails if the vault page or its heading is removed.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

const vaultPage = read('src/pages/VaultPage.svelte');

assert.match(vaultPage, /heading="Password Vault"/, 'Vault page has the Password Vault heading');

console.log('test-3980-vault-heading: PASS');
