// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the Devices page lists Agent version and Last seen as real
// table columns, not only row fields. Removing either header fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'DevicesPage.svelte');
const content = fs.readFileSync(file, 'utf8');

const required = ["label: 'Agent version'", "label: 'Last seen'"];

for (const label of required) {
  assert.ok(
    content.includes(label),
    `${file} must list the ${label} column for the devices page.`,
  );
}

console.log('test-6611-devices-columns: PASS');
