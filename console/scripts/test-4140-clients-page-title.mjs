// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Clients page keeps its page title so admins always know
// which page they are on. The test fails if the title is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'ClientsPage.svelte');
const content = fs.readFileSync(file, 'utf8');

const title = 'title="Managed clients"';

assert.ok(
  content.includes(title),
  `${file} must render the Managed clients page title`,
);

console.log('test-4140-clients-page-title: PASS');
