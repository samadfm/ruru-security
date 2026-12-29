// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the vault page no longer asks for raw base64 X25519 keys, wrapped CVK or nonce.
// Fails if any of those inputs, handleAddMember or the Add member button remain in console/src/pages/VaultPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/VaultPage.svelte'), 'utf8');

assert.ok(!/X25519 Public Key \(base64\)/.test(page), 'raw X25519 key input must be removed from the vault page');
assert.ok(!/Wrapped CVK \(base64\)/.test(page), 'wrapped CVK input must be removed from the vault page');
assert.ok(!/CVK Wrap Nonce \(base64\)/.test(page), 'CVK wrap nonce input must be removed from the vault page');
assert.ok(!/handleAddMember/.test(page), 'handleAddMember must be removed from the vault page');
assert.ok(!/\bAdd member\b/.test(page), 'Add member button must be removed from the vault page');
assert.match(page, /Adding members is not available yet\. It needs the Ruru tray app vault screen, which is being built\./, 'vault page must explain how members are added');

console.log('test-6613-vault-no-raw-keys: PASS');
