// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the Dashboard device scores empty state says plainly what
// will appear here and links to the Devices list. Fails if the sentence or
// the link is removed from DashboardPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const dashboard = fs.readFileSync(
  path.join(root, 'src', 'pages', 'DashboardPage.svelte'),
  'utf8',
);

// The empty state must say plainly what will appear here.
assert.ok(
  dashboard.includes('Devices will appear here once they check in.'),
  'Dashboard device scores empty state must say what will appear here',
);

// The empty state must link to the Devices list.
assert.ok(
  dashboard.includes("onNavigate('devices')"),
  'Dashboard device scores empty state must link to the Devices page',
);

console.log('test-6559-dashboard-empty: PASS');
