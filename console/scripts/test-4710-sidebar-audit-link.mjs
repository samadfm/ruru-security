// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Audit log sidebar link must still exist in the console
// navigation. Fails if the Activity nav item (which opens the audit log page)
// or its label is removed from App.svelte, or if Sidebar.svelte stops rendering
// item labels as link text.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

const app = read('src/App.svelte');
const sidebar = read('src/lib/ui/Sidebar.svelte');

// The Activity nav item opens the audit log page.
assert.match(app, /key: 'activity'/, 'activity nav item key missing from sidebar');
assert.match(app, /id: 'activity'/, 'activity nav item id missing from sidebar');
assert.match(app, /expertLabel: 'Activity'/, 'Audit log link label missing from sidebar');

// The main nav map block wires each item to navigateTo, so clicking the
// activity button opens the audit log page.
const mainNavBlock = app.match(/mainNavItems\.map\(\(item\)[\s\S]*?\)\)\}/);
assert.ok(mainNavBlock, 'mainNavItems map block is present');
assert.match(mainNavBlock[0], /navigateTo\(item\.id, item\.key\)/);

// The sidebar renders every nav item label as the link text.
assert.match(
  sidebar,
  /<span>\{item\.label\}<\/span>/,
  'sidebar no longer renders nav item labels',
);

console.log('test-4710-sidebar-audit-link: PASS');
