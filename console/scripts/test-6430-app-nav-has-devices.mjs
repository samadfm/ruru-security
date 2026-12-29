// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Devices nav item must still exist in the console
// main navigation so the devices page stays reachable from the sidebar.
// Fails if the Devices nav item with key devices is removed from App.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const app = fs.readFileSync(path.join(root, 'src', 'App.svelte'), 'utf8');

// The Devices nav item is registered in the main navigation.
assert.match(app, /key: 'devices',/, 'Devices nav item key missing from App.svelte');
assert.match(app, /id: 'devices',/, 'Devices nav item id missing from App.svelte');
assert.match(app, /expertLabel: 'Devices',/, 'Devices link label missing from App.svelte');

console.log('test-6430-app-nav-has-devices: PASS');
