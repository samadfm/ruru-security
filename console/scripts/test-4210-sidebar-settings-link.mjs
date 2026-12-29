// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Settings sidebar link must still exist in the console
// navigation. Fails if App.svelte stops passing settings items to the sidebar,
// or if Sidebar.svelte stops rendering the Settings group and its item labels.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

const app = read('src/App.svelte');
const sidebar = read('src/lib/ui/Sidebar.svelte');

// App.svelte wires the settings navigation items into the sidebar.
assert.match(app, /settingsItems=\{settingsNavItems/);

// The Settings group heading is rendered in the sidebar nav.
assert.match(
  sidebar,
  /<div class="glass-sidebar__group-label">Settings<\/div>/,
  'Sidebar.svelte must keep the Settings group heading',
);

// Each settings item label is rendered as the link text.
assert.match(
  sidebar,
  /<span>\{item\.label\}<\/span>/,
  'Sidebar.svelte must render settings item labels as links',
);

console.log('test-4210-sidebar-settings-link: PASS');
