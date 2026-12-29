// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: when there are 0 devices the Dashboard shows an EmptyState
// telling the admin to add devices instead of three zero KPI cards.
// Fails if the EmptyState or the conditional hiding of the KPI cards is
// removed from DashboardPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const dashboard = fs.readFileSync(
  path.join(root, 'src', 'pages', 'DashboardPage.svelte'),
  'utf8',
);

// The three fleet KPI cards must be hidden when there are no devices.
const ifIdx = dashboard.indexOf('{#if totalDevices > 0}');
assert.ok(ifIdx !== -1, 'Dashboard must conditionally render the fleet KPI cards on totalDevices > 0');

const elseIdx = dashboard.indexOf('{:else if dashboard}', ifIdx);
assert.ok(elseIdx !== -1, 'Dashboard must have an else branch that shows once the dashboard has loaded, so a failed or slow load never says No devices yet');

// The EmptyState telling the admin to add devices must be in that else branch.
const emptyIdx = dashboard.indexOf('No devices yet', elseIdx);
assert.ok(emptyIdx !== -1 && emptyIdx > elseIdx, 'Dashboard EmptyState for no devices must be in the else branch');
assert.ok(
  dashboard.includes('Add devices'),
  'Dashboard EmptyState must tell the admin to open Add devices',
);

console.log('test-6642-dashboard-no-devices: PASS');
