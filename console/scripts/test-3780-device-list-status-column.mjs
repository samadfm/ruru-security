// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Devices page table shows a Status column header so owners
// can see each enrolled device's protection state at a glance. Removing that
// column header fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'DevicesPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.match(
  content,
  /label: 'Status'/,
  `${file} must define a Status column header for the devices list.`,
);

console.log('test-3780-device-list-status-column: PASS');
