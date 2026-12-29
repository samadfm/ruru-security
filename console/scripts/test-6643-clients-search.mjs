// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Clients page keeps a search input bound to a name filter
// so admins can find a client by name. Removing the search breaks this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/ClientsPage.svelte'), 'utf8');

// The search input keeps its id so the toolbar filter can bind to it.
assert.match(
  page,
  /id="cli-filter"/,
  'ClientsPage.svelte must keep the search input id',
);

// The input is a search field so browsers offer search behaviour.
assert.match(
  page,
  /type="search"/,
  'ClientsPage.svelte must keep the search input type',
);

// The label names what the search matches.
assert.match(
  page,
  /label="Search clients"/,
  'ClientsPage.svelte must keep the Search clients label',
);

// The input is bound to the filter query.
assert.match(
  page,
  /bind:value=\{query\}/,
  'ClientsPage.svelte must bind the search input to the filter query',
);

// The client list is filtered by the search query.
assert.ok(
  page.includes('filteredClients'),
  'ClientsPage.svelte must filter the client list by name',
);

console.log('test-6643-clients-search: PASS');
