// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the Devices page source still lists a Status column.
// Removing the Status column from the devices table fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'DevicesPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.match(
  content,
  /label: 'Status'/,
  `${file} must list a Status column for the devices page.`,
);

console.log('test-4960-devices-columns: PASS');
