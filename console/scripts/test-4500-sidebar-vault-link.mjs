// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Password vault sidebar link must still exist.
// Fails if the vault nav item or its label is removed from App.svelte,
// or if Sidebar.svelte stops rendering item labels as link text.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

const app = read('src/App.svelte');
const sidebar = read('src/lib/ui/Sidebar.svelte');

// The vault nav item is registered in the main navigation.
assert.match(app, /key: 'vault',/, 'vault nav item key missing from sidebar');
assert.match(app, /id: 'vault',/, 'vault nav item id missing from sidebar');
assert.match(app, /expertLabel: 'Password vault',/, 'Password vault link label missing from sidebar');

// The sidebar renders every nav item label as the link text.
assert.match(sidebar, /<span>\{item\.label\}<\/span>/, 'sidebar no longer renders nav item labels');

console.log('test-4500-sidebar-vault-link: PASS');
