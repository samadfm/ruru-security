// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Device & hardware summary on DeviceDetailPage shows Last
// seen as relative time words with the exact date and time in the title
// attribute, and shows the Agent version. Fails if either is removed from the
// summary card.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src/pages/DeviceDetailPage.svelte');
const content = fs.readFileSync(file, 'utf8');

// The page formats times with the shared relative time helper.
assert.ok(
  content.includes("import { formatRelativeTime } from '../lib/time';"),
  `${file} must import the shared formatRelativeTime helper`,
);

// The summary shows Last seen as relative time words, with the exact time kept
// in the title attribute of the time element.
assert.ok(
  content.includes('<time datetime={device.last_seen} title={device.last_seen}>{formatRelativeTime(device.last_seen)}</time>'),
  `${file} must show Last seen as relative time with the exact time in the title attribute`,
);

// The summary shows the Agent version.
assert.ok(
  content.includes('<dt>Agent version</dt>'),
  `${file} must show Agent version in the Device & hardware summary`,
);

console.log('test-6623-device-detail-last-seen: PASS');
