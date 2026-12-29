// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the console router still maps the devices path to the
// Devices page component. Fails if the devices route or its page component
// is removed from console/src/App.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const app = fs.readFileSync(path.join(root, 'src/App.svelte'), 'utf8');

// The devices page component is imported in the router source.
assert.ok(
  app.includes("import DevicesPage from './pages/DevicesPage.svelte';"),
  'devices page import missing from App.svelte',
);

// The devices nav item is registered in the main navigation.
assert.ok(app.includes("key: 'devices',"), 'devices nav item key missing from App.svelte');
assert.ok(app.includes("id: 'devices',"), 'devices nav item id missing from App.svelte');
assert.ok(app.includes("expertLabel: 'Devices',"), 'Devices nav item label missing from App.svelte');

// The devices path maps to the devices page title and page component.
assert.ok(app.includes("case 'devices':"), 'devices page title case missing from App.svelte');
assert.ok(app.includes("activePage === 'devices'"), 'devices route registration missing from App.svelte');
assert.ok(app.includes('<DevicesPage'), 'devices page component rendering missing from App.svelte');

console.log('test-5170-devices-route: PASS');
