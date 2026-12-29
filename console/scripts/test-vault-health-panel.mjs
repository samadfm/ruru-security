// SPDX-License-Identifier: AGPL-3.0-only
// Contract check for TASK 130-02: Vault health panel mounted behind a Password health button.
// Fails if VaultHealthPanel.svelte is removed or the mount in VaultPage.svelte is removed.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

const panel = read('src/components/VaultHealthPanel.svelte');
const vaultPage = read('src/pages/VaultPage.svelte');

// 1. VaultHealthPanel component exists and declares its props interface
assert.match(panel, /interface Props/, 'VaultHealthPanel component exists');

// 2. Panel imports health helpers
assert.match(panel, /from '\.\.\/lib\/vault\/health'/, 'Panel imports from vault health module');
assert.match(panel, /passwordStrength/, 'Panel uses passwordStrength');
assert.match(panel, /findReused/, 'Panel uses findReused');
assert.match(panel, /isOld/, 'Panel uses isOld');

// 3. Panel takes items prop
assert.match(panel, /readonly items: readonly VaultItem\[\]/, 'Panel declares items prop of type VaultItem[]');

// 4. Panel shows counts for each category
assert.match(panel, /Weak passwords/, 'Panel shows weak password count');
assert.match(panel, /Reused passwords/, 'Panel shows reused password count');
assert.match(panel, /Old passwords/, 'Panel shows old password count');

// 5. Panel shows a list per category
assert.match(panel, /Weak passwords \(/, 'Panel lists weak passwords with count');
assert.match(panel, /Reused passwords \(/, 'Panel lists reused passwords with count');
assert.match(panel, /Old passwords \(/, 'Panel lists old passwords with count');

// 6. VaultPage imports and mounts the panel
assert.match(vaultPage, /VaultHealthPanel/, 'VaultPage references VaultHealthPanel');
assert.match(vaultPage, /from '\.\.\/components\/VaultHealthPanel\.svelte'/, 'VaultPage imports VaultHealthPanel');

// 7. VaultPage mounts the panel behind a Password health button
assert.match(vaultPage, /Password health/, 'VaultPage has Password health button');
assert.match(vaultPage, /Hide password health/, 'VaultPage toggles password health panel');
assert.match(vaultPage, /<VaultHealthPanel items=\{healthItems\} \/>/, 'VaultPage mounts VaultHealthPanel');

console.log('test-vault-health-panel: PASS');
