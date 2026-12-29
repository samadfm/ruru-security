// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Policies sidebar link must still exist in the console
// navigation. Fails if the Policies nav item or its label is removed from
// App.svelte, or if Sidebar.svelte stops rendering item labels as link text.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

const app = read('src/App.svelte');
const sidebar = read('src/lib/ui/Sidebar.svelte');

// The Policies nav item is registered in the settings navigation.
assert.match(app, /key: 'policies',/, 'policies nav item key missing from sidebar');
assert.match(app, /id: 'policies',/, 'policies nav item id missing from sidebar');
assert.match(app, /simpleLabel: 'Rules',/, 'Policies link label missing from sidebar');

// The settings nav wires each item to navigateTo, so clicking the policies
// button opens the policies page.
assert.match(
  app,
  /settingsNavItems[\s\S]*?navigateTo\(item\.id, item\.key, item\.anchor\)/,
  'settings nav does not wire policies to navigateTo',
);

// The sidebar renders every nav item label as the link text.
assert.match(
  sidebar,
  /<span>\{item\.label\}<\/span>/,
  'sidebar no longer renders nav item labels',
);

console.log('test-4740-sidebar-policies-link: PASS');
