// SPDX-License-Identifier: AGPL-3.0-only
// The Add client button on the Clients page must keep its sentence case label
// and its click handler so new clients can still be added. Fails if either is
// removed or renamed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'ClientsPage.svelte');
const content = fs.readFileSync(file, 'utf8');

// --- Add client button text -------------------------------------------------

assert.match(
  content,
  />Add client<\/Button>/,
  'ClientsPage.svelte Add client button must say Add client',
);

assert.ok(
  !content.includes('>Add Client</Button>'),
  'ClientsPage.svelte must not use the capitalised Add Client label',
);

// --- Add client button click handler ----------------------------------------

assert.match(
  content,
  /onclick=\{openAddClientDialog\}/,
  'ClientsPage.svelte Add client button must call openAddClientDialog',
);

console.log('PASS: Clients page Add client button label and click handler still exist');
