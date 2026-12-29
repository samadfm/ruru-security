// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the software inventory tab keeps its "Installed software"
// heading. Removing the Card heading fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'components', 'client', 'ClientSoftwareInventory.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.ok(
  content.includes('heading="Installed software"'),
  `${file} must keep the software tab heading "Installed software"`,
);

console.log('test-3960-software-tab-title: PASS');
