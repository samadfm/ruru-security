// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const page = fs.readFileSync(path.join(root, 'src/pages/VaultPage.svelte'), 'utf8');

assert.match(page, /Click Password vault in the left menu\./);
assert.match(page, /Choose Personal vault/);
assert.match(page, /Shared vault/);
assert.match(page, /Without the master password and the recovery key nobody can open the vault, not even an administrator\./);
assert.doesNotMatch(page, /Creating a vault is not available in this version yet/);

console.log('test-6710-vault-tray-create-steps: PASS');
