// SPDX-License-Identifier: AGPL-3.0-only
// Contract check for the Clients page: the Add client button must remain on
// the page so owners can add the first client whose computers need protection.
// Removing the button or its click handler fails this test.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'ClientsPage.svelte');
const content = fs.readFileSync(file, 'utf8');

// --- Add client button present on the Clients page ---------------------------

assert.match(
  content,
  />Add client<\/Button>/,
  'ClientsPage.svelte must contain the Add client button label',
);

assert.ok(
  !content.includes('>Add Client</Button>'),
  'ClientsPage.svelte must not use the capitalised Add Client label',
);

// --- Add client button click handler -----------------------------------------

assert.match(
  content,
  /onclick=\{openAddClientDialog\}/,
  'ClientsPage.svelte Add client button must call openAddClientDialog',
);

console.log('test-4950-clients-page-add: PASS');
