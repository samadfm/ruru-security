// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the sidebar still links to clients, devices, alerts and the
// audit log. Fails if any of those nav items or their labels are removed from
// App.svelte, or if Sidebar.svelte stops rendering item labels as link text.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

const app = read('src/App.svelte');
const sidebar = read('src/lib/ui/Sidebar.svelte');

// The clients nav item is registered in the main navigation.
assert.match(app, /key: 'clients',/, 'clients nav item key missing from sidebar');
assert.match(app, /id: 'clients',/, 'clients nav item id missing from sidebar');
assert.match(app, /expertLabel: 'Clients',/, 'Clients link label missing from sidebar');

// The devices nav item is registered in the main navigation.
assert.match(app, /key: 'devices',/, 'devices nav item key missing from sidebar');
assert.match(app, /id: 'devices',/, 'devices nav item id missing from sidebar');
assert.match(app, /expertLabel: 'Devices',/, 'Devices link label missing from sidebar');

// The alerts nav item is registered in the main navigation.
assert.match(app, /key: 'alerts',/, 'alerts nav item key missing from sidebar');
assert.match(app, /id: 'alerts',/, 'alerts nav item id missing from sidebar');
assert.match(app, /expertLabel: 'Alerts',/, 'Alerts link label missing from sidebar');

// The activity nav item opens the audit log page.
assert.match(app, /key: 'activity',/, 'activity nav item key missing from sidebar');
assert.match(app, /id: 'activity',/, 'activity nav item id missing from sidebar');
assert.match(app, /expertLabel: 'Activity',/, 'Audit log link label missing from sidebar');

// The main nav map block wires each item to navigateTo, so clicking opens the page.
const mainNavBlock = app.match(/mainNavItems\.map\(\(item\)[\s\S]*?\)\)\}/);
assert.ok(mainNavBlock, 'mainNavItems map block is present');
assert.match(mainNavBlock[0], /navigateTo\(item\.id, item\.key\)/);

// The sidebar renders every nav item label as the link text.
assert.match(
  sidebar,
  /<span>\{item\.label\}<\/span>/,
  'sidebar no longer renders nav item labels',
);

console.log('test-5150-nav-links: PASS');
