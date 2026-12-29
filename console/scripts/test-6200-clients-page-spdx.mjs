// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: ClientsPage.svelte must keep the SPDX licence comment as its
// first line. Fails if the first line is changed or removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const pageSrc = fs.readFileSync(
  path.join(root, 'src/pages/ClientsPage.svelte'),
  'utf8',
);

const firstLine = pageSrc.split('\n')[0];
assert.strictEqual(
  firstLine,
  '<!-- SPDX-License-Identifier: AGPL-3.0-only -->',
  'console/src/pages/ClientsPage.svelte must start with the SPDX licence comment',
);

console.log('test-6200-clients-page-spdx: PASS - ClientsPage.svelte first line is the SPDX licence comment');
