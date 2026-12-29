// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Activity page (audit log) must keep its page heading so
// operators can confirm they are on the right page before reviewing activity.
// Removing or renaming the heading fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'ActivityPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.ok(
  content.includes(`<PageHeader title={clientId ? 'Client activity' : 'Activity'}`),
  `${file} must keep the audit log page heading`,
);

console.log('test-4250-audit-title: PASS');
