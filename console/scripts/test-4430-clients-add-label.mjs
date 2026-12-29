// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Clients page must keep its Add client button label so
// owners can add the first client whose computers need protection. Removing
// the label fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'ClientsPage.svelte');
const content = fs.readFileSync(file, 'utf8');

const label = '>Add client</Button>';

assert.ok(
  content.includes(label),
  `${file} must contain the Add client button label: Add client`,
);

console.log('test-4430-clients-add-label: PASS');
