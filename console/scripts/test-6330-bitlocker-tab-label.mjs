// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the device detail page keeps its BitLocker tab.
// Fails if the tab with id bitlocker is removed from DeviceDetailPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'DeviceDetailPage.svelte');
const content = fs.readFileSync(file, 'utf8');

// The BitLocker tab id must remain in the tab list so the tab renders.
assert.match(
  content,
  /id: 'bitlocker', label: 'BitLocker'/,
  `${file} must keep the BitLocker tab with id bitlocker`,
);

console.log('test-6330-bitlocker-tab-label: PASS');
