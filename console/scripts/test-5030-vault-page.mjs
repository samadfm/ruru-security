// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the password vault page still exposes the Add item button label.
// Fails if the Add item button label is removed from console/src/pages/VaultPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/VaultPage.svelte'), 'utf8');

assert.match(page, /Add item/, 'Add item button label missing from vault page');

console.log('test-5030-vault-page: PASS');
