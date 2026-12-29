// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Clients page keeps its card heading so operators always
// see what the list is for. Fails if the heading is removed or renamed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'ClientsPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.ok(
  content.includes('<Card heading={`Your Clients (${clients.length})`}>'),
  `${file} must keep the Your Clients card heading`,
);

console.log('test-4610-clients-heading: PASS');
