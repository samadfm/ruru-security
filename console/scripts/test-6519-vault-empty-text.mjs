// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the vault page empty state explains Personal vault and Shared vault in plain text.
// Fails if either phrase is removed from console/src/pages/VaultPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/VaultPage.svelte'), 'utf8');

assert.match(page, /Personal vault/, 'Vault page missing Personal vault explanation');
assert.match(page, /Shared vault/, 'Vault page missing Shared vault explanation');

console.log('test-6519-vault-empty-text: PASS');
