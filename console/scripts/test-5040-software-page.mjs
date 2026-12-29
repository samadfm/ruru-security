// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the software page keeps its Uninstall button label on
// each installed program row. Removing the Uninstall button fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(
  path.join(root, 'src/components/client/ClientSoftwareInventory.svelte'),
  'utf8'
);

assert.match(
  page,
  />\s*Uninstall\s*<\/Button>/,
  'ClientSoftwareInventory.svelte software page must render an Uninstall button for each installed program',
);

console.log('test-5040-software-page: PASS');
