// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the device detail page shows the device hostname as its
// main heading. Fails if the h2 heading binding device.hostname is removed
// from DeviceDetailPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'DeviceDetailPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.ok(
  content.includes('<h2>{device.hostname}</h2>'),
  `${file} must keep the hostname heading`,
);

console.log('test-5400-device-detail-header: PASS');
