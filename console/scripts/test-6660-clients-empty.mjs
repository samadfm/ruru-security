// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: when there are 0 clients the Clients page empty state says
// Add your first Client and buttons straight to the add client action.
// Fails if the empty state, its title, or its add client button is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'ClientsPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.ok(
  content.includes('EmptyState'),
  `${file} must use the EmptyState component for the zero clients state`,
);
assert.ok(
  content.includes('title="Add your first Client"'),
  `${file} empty state title must say Add your first Client`,
);
assert.ok(
  content.includes('onclick={openAddClientDialog}'),
  `${file} empty state must have a button to the add client action`,
);

console.log('test-6660-clients-empty: PASS');
