// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Devices page has a plain status filter (All, Online,
// Offline, Pending approval) that filters the already loaded device rows, so
// owners can narrow the table without a server round trip. Removing the filter
// or a status option fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/DevicesPage.svelte'), 'utf8');

assert.match(
  page,
  /id="dev-status-filter"/,
  'DevicesPage.svelte must keep the status filter id',
);

assert.match(
  page,
  /label="Status"/,
  'DevicesPage.svelte must keep the Status filter label',
);

for (const label of ['All', 'Online', 'Offline', 'Pending approval']) {
  assert.ok(
    page.includes(`label: '${label}'`),
    `DevicesPage.svelte must offer the ${label} status filter option`,
  );
}

assert.match(
  page,
  /let statusFilter/,
  'DevicesPage.svelte must declare the status filter state',
);

// The filter narrows the devices already loaded rather than requesting more
// from the server.
assert.match(
  page,
  /statusFilter ===/,
  'DevicesPage.svelte must apply the status filter to the loaded devices',
);

console.log('test-6640-devices-status-filter: PASS');
