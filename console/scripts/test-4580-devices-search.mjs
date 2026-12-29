// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Devices page keeps a search input bound to the filter
// query so admins can search the enrolled device list. Removing the input
// fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/DevicesPage.svelte'), 'utf8');

assert.match(
  page,
  /id="dev-filter"/,
  'DevicesPage.svelte must keep the search input id',
);

assert.match(
  page,
  /type="search"/,
  'DevicesPage.svelte must keep the search input type',
);

assert.match(
  page,
  /label="Search devices"/,
  'DevicesPage.svelte must keep the Search devices label',
);

assert.match(
  page,
  /bind:value=\{query\}/,
  'DevicesPage.svelte must bind the search input to the filter query',
);

console.log('test-4580-devices-search: PASS');
