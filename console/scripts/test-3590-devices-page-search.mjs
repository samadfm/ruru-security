// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Devices page search input stays present so admins can
// filter the enrolled device list. Removing the search input fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/DevicesPage.svelte'), 'utf8');

// The search input keeps its id so the toolbar filter can bind to it.
assert.match(
  page,
  /id="dev-filter"/,
  'DevicesPage.svelte must keep the search input id',
);

// The input is a search field so browsers offer search behaviour.
assert.match(
  page,
  /type="search"/,
  'DevicesPage.svelte must keep the search input type',
);

// The label names what the search matches.
assert.match(
  page,
  /label="Search devices"/,
  'DevicesPage.svelte must keep the Search devices label',
);

console.log('test-3590-devices-page-search: PASS');
