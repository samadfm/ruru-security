// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Settings group label in the sidebar must still exist
// so customers can find settings in the console navigation. Fails if the
// label is removed or renamed in Sidebar.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

const sidebar = read('src/lib/ui/Sidebar.svelte');

// The settings group heading names the section "Settings" in sentence case.
assert.match(
  sidebar,
  /<div class="glass-sidebar__group-label">Settings<\/div>/,
  'Sidebar.svelte must keep the Settings group label',
);

// Each settings item label is rendered as link text in the settings group.
assert.match(
  sidebar,
  /<span>\{item\.label\}<\/span>/,
  'Sidebar.svelte must render settings item labels',
);

console.log('test-4730-sidebar-settings-label: PASS');
