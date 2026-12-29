// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Add Client form on the Clients page keeps its Company
// name field label so owners know what to enter. Fails if the label is
// removed or renamed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'ClientsPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.match(
  content,
  /id="cli-name"[\s\S]{0,300}?label="Company name"/,
  'ClientsPage.svelte add client form must keep the Company name label on the name field',
);

console.log('test-3850-clients-add-form: PASS');
