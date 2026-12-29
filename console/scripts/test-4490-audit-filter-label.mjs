// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the audit log page keeps its activity type filter label so
// admins can narrow the log to sign ins or changes. Removing the label fails
// this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'ActivityPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.ok(
  content.includes('label="Activity type"'),
  `${file} must keep the activity type filter label: Activity type`,
);

console.log('test-4490-audit-filter-label: PASS');
