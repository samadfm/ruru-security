// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Application control page heading must be present in the
// page source. Removing the heading fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'ProtectionApplicationControlPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.ok(
  content.includes('title="Application control"'),
  `${file} must contain the Application control page heading`,
);

console.log('test-4520-app-control-heading: PASS');
