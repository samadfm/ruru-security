// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: DeviceDetailPage.svelte keeps the Processes, Services and
// Event log tabs, each with its list button (List processes, List services,
// Read event log). The test fails if any tab or button is removed from the
// page. The page itself is not changed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const src = fs.readFileSync(path.join(root, 'src/pages/DeviceDetailPage.svelte'), 'utf8');

// The tabs array declares the Processes tab for this device page.
assert.ok(
  src.includes("{ id: 'processes', label: 'Processes' }"),
  'DeviceDetailPage.svelte must keep the Processes tab'
);

// The tabs array declares the Services tab for this device page.
assert.ok(
  src.includes("{ id: 'services', label: 'Services' }"),
  'DeviceDetailPage.svelte must keep the Services tab'
);

// The tabs array declares the Event log tab for this device page.
assert.ok(
  src.includes("{ id: 'eventlog', label: 'Event log' }"),
  'DeviceDetailPage.svelte must keep the Event log tab'
);

// The Processes tab keeps its List processes button wired to the action.
assert.ok(
  src.includes("onclick={triggerListProcesses}") && src.includes("'List processes'"),
  'DeviceDetailPage.svelte must keep the List processes button'
);

// The Services tab keeps its List services button wired to the action.
assert.ok(
  src.includes("onclick={triggerListServices}") && src.includes("'List services'"),
  'DeviceDetailPage.svelte must keep the List services button'
);

// The Event log tab keeps its Read event log button wired to the action.
assert.ok(
  src.includes("onclick={triggerReadEventLog}") && src.includes("'Read event log'"),
  'DeviceDetailPage.svelte must keep the Read event log button'
);

console.log('test-3220-device-detail-tabs: PASS');
