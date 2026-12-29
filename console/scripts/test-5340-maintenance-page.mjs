// SPDX-License-Identifier: AGPL-3.0-only
// The maintenance windows page must keep its Create Window button label so
// admins can add a maintenance window. Fails if the label is removed or renamed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'PatchesPage.svelte');
const content = fs.readFileSync(file, 'utf8');

// --- Create Window button label ---------------------------------------------

assert.match(
  content,
  /Create Window/,
  'PatchesPage.svelte maintenance windows page must have a Create Window button label',
);

assert.ok(
  !content.includes('create window'),
  'PatchesPage.svelte must not use lower case create window label',
);

console.log('test-5340-maintenance-page: PASS');
