// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Password vault sidebar link must still exist in the
// console navigation. Fails if the vault nav item or its label is removed
// from App.svelte, or if Sidebar.svelte stops rendering item labels.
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
assert.match(app, /key: 'vault',/);
assert.match(app, /id: 'vault',/);
assert.match(app, /expertLabel: 'Password vault',/);

// The main nav map block wires each item to navigateTo, so clicking the
// vault button opens the vault page.
const mainNavBlock = app.match(/mainNavItems\.map\(\(item\)[\s\S]*?\)\)\}/);
assert.ok(mainNavBlock, 'mainNavItems map block is present');
assert.match(mainNavBlock[0], /navigateTo\(item\.id, item\.key\)/);

// The sidebar renders every nav item label as the link text.
assert.match(sidebar, /<span>\{item\.label\}<\/span>/);

console.log('test-3870-sidebar-vault-link: PASS');
