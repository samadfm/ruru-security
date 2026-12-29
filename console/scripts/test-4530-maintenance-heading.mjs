// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Maintenance Windows page heading must be present in the
// page source. Removing the heading fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'PatchesPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.ok(
  content.includes('<h3>Maintenance Windows</h3>'),
  `${file} must contain the Maintenance Windows heading`,
);

console.log('test-4530-maintenance-heading: PASS');
