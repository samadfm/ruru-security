// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the password vault page still shows its page heading.
// Fails if the Password Vault heading is removed from VaultPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/VaultPage.svelte'), 'utf8');

assert.match(page, /<Card heading="Password Vault"/, 'Password Vault heading missing from vault page');

console.log('test-4320-vault-page-heading: PASS');
