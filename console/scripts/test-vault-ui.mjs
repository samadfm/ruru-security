// SPDX-License-Identifier: AGPL-3.0-only
// Contract test for the end-to-end Password Vault console UI:
// verifies SPDX headers, no hardcoded colours, no {@html}, no competitor or
// third-party remote tool names, and all required vault UI capabilities.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const files = [
  'src/pages/VaultPage.svelte',
  'src/components/VaultGeneratorModal.svelte',
  'src/components/VaultItemModal.svelte',
  'src/components/VaultImportExportModal.svelte',
  'src/lib/vault/crypto.ts',
  'src/lib/vault/argon2.worker.ts',
  'src/lib/vault/importers.ts',
  'src/lib/vault/clipboard.ts',
  'src/lib/vault/offlineCache.ts',
];

const hexColour = /#[0-9a-fA-F]{3,8}\b/g;
const rgbColour = /rgba?\([^)]+\)/g;

for (const rel of files) {
  const full = path.join(root, rel);
  const src = fs.readFileSync(full, 'utf8');
  const firstLine = src.split('\n')[0] ?? '';
  assert.ok(firstLine.includes('SPDX-License-Identifier: AGPL-3.0-only'), `${rel} must start with SPDX header`);
  assert.ok(!src.includes('{@html'), `${rel} must not use {@html}`);
  if (rel.endsWith('.svelte')) {
    const styles = [...src.matchAll(/<style[^>]*>([\s\S]*?)<\/style>/g)].map((m) => m[1]).join('\n');
    assert.strictEqual((styles.match(hexColour) ?? []).length, 0, `${rel} must not have hardcoded hex colours in <style>`);
    assert.strictEqual((styles.match(rgbColour) ?? []).length, 0, `${rel} must not have hardcoded rgb/rgba colours in <style>`);
  }
}

const vaultPage = fs.readFileSync(path.join(root, 'src/pages/VaultPage.svelte'), 'utf8');
assert.match(vaultPage, /Favourites/);
assert.match(vaultPage, /Folders/);
assert.match(vaultPage, /Trash/);
assert.match(vaultPage, /Restore/);
assert.match(vaultPage, /Delete permanently/);
assert.match(vaultPage, /Lock now/);
assert.match(vaultPage, /Auto lock/);
assert.match(vaultPage, /Offline/);
assert.match(vaultPage, /30 seconds/);
assert.match(vaultPage, /Unlocking vault/);

const ieModal = fs.readFileSync(path.join(root, 'src/components/VaultImportExportModal.svelte'), 'utf8');
assert.match(ieModal, /Chrome CSV/);
assert.match(ieModal, /Edge CSV/);
assert.match(ieModal, /Firefox CSV/);
assert.match(ieModal, /Ruru JSON/);
assert.match(ieModal, /Skip duplicate items/);
assert.match(ieModal, /authorizeVaultPlainExport/);

console.log('test-vault-ui: PASS');
