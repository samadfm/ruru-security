// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the console router still maps the clients path to the
// Clients page component. Fails if the clients route or its page component
// is removed from console/src/App.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const app = fs.readFileSync(path.join(root, 'src/App.svelte'), 'utf8');

// The clients page component is imported in the router source.
assert.ok(
  app.includes("import ClientsPage from './pages/ClientsPage.svelte';"),
  'clients page import missing from App.svelte',
);

// The clients nav item is registered in the main navigation.
assert.ok(app.includes("key: 'clients',"), 'clients nav item key missing from App.svelte');
assert.ok(app.includes("id: 'clients',"), 'clients nav item id missing from App.svelte');
assert.ok(app.includes("expertLabel: 'Clients',"), 'Clients nav item label missing from App.svelte');

// The clients path maps to the clients page title and page component.
assert.ok(app.includes("case 'clients':"), 'clients page title case missing from App.svelte');
assert.ok(app.includes("activePage === 'clients'"), 'clients route registration missing from App.svelte');
assert.ok(app.includes('<ClientsPage'), 'clients page component rendering missing from App.svelte');

console.log('test-5160-clients-route: PASS');
