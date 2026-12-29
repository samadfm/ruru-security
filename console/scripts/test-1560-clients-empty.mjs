// SPDX-License-Identifier: AGPL-3.0-only
// The Clients list shows an empty state when no clients exist. Removing the
// empty state, its title, or its add client button fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'ClientsPage.svelte');
const content = fs.readFileSync(file, 'utf8');

const required = [
  'EmptyState',
  'title="Add your first Client"',
  'onclick={openAddClientDialog}',
];

for (const snippet of required) {
  assert.ok(
    content.includes(snippet),
    `${file} must keep the empty state text: ${snippet}`,
  );
}

console.log('test-1560-clients-empty: PASS');
