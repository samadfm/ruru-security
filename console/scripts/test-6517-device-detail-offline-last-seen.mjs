// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: when a device is offline, DeviceDetailPage shows last seen as
// plain relative words such as "3 hours ago" using the shared time helper, with
// the exact time in the title attribute. Fails if the helper, the relative
// text, or the title attribute is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src/pages/DeviceDetailPage.svelte');
const content = fs.readFileSync(file, 'utf8');

// The page formats the offline last check-in with the shared helper.
assert.ok(
  content.includes("import { formatRelativeTime } from '../lib/time';"),
  `${file} must import the shared formatRelativeTime helper`,
);

// The offline notice shows Last seen as relative time words.
assert.ok(
  content.includes('{formatRelativeTime(device.last_seen)}'),
  `${file} must show Last seen as relative time words`,
);

// The exact time stays in the title attribute of the time element.
assert.ok(
  content.includes('<time datetime={device.last_seen} title={device.last_seen}>'),
  `${file} must put the exact Last seen time in the title attribute`,
);

console.log('test-6517-device-detail-offline-last-seen: PASS');
