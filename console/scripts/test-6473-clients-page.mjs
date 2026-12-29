// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the Clients page still exists under console/src/pages and
// App.svelte still imports and references it, so the Clients page stays
// reachable from the console shell. Fails if the page file or the
// App.svelte reference is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = path.join(root, 'src', 'pages', 'ClientsPage.svelte');
const app = path.join(root, 'src', 'App.svelte');

assert.ok(
  fs.existsSync(page),
  'console/src/pages/ClientsPage.svelte must exist so the Clients page is reachable',
);

const appSrc = fs.readFileSync(app, 'utf8');
assert.ok(
  appSrc.includes("import ClientsPage from './pages/ClientsPage.svelte';"),
  'App.svelte must import ClientsPage from ./pages/ClientsPage.svelte',
);
assert.ok(
  appSrc.includes("| 'clients'"),
  "App.svelte must list 'clients' in the NavPageId type",
);
assert.ok(
  appSrc.includes("key: 'clients',"),
  "App.svelte must keep the clients nav item key",
);
assert.ok(
  appSrc.includes("id: 'clients',"),
  "App.svelte must keep the clients nav item id",
);

console.log('test-6473-clients-page: PASS');
