// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: DeviceDetailPage.svelte keeps the Ransomware restore tab.
// The tab id starts with ransomware and its branch is wired in the page.
// The test fails if the tab id is removed from the page. The page itself is
// not changed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'DeviceDetailPage.svelte');
const content = fs.readFileSync(file, 'utf8');

// The TabId type declares the Ransomware restore tab for this device page.
assert.ok(
  content.includes("'ransomware-restore'"),
  'DeviceDetailPage.svelte must keep the Ransomware restore tab id'
);

// The ransomware restore tab branch is wired to the active tab.
assert.ok(
  content.includes("activeTab === 'ransomware-restore'"),
  'DeviceDetailPage.svelte must wire the Ransomware restore tab'
);

console.log('test-6350-device-detail-tabs-ransomware: PASS');
