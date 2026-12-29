// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: DeviceDetailPage.svelte keeps the Read event log button
// text on the Event log tab. The test fails if the button text is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const src = fs.readFileSync(path.join(root, 'src/pages/DeviceDetailPage.svelte'), 'utf8');

assert.ok(
  src.includes("'Read event log'"),
  'DeviceDetailPage.svelte must keep the Read event log button text'
);

assert.ok(
  src.includes('onclick={triggerReadEventLog}'),
  'DeviceDetailPage.svelte must keep the Read event log button wired to its action'
);

console.log('test-4060-device-eventlog-read: PASS');
