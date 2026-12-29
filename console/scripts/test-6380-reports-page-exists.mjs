// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the reports page still exists under console/src/pages.
// Fails if console/src/pages/ClientDetailPage.svelte (which hosts the Reports section) is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = path.join(root, 'src', 'pages', 'ClientDetailPage.svelte');
const content = fs.readFileSync(page, 'utf8');

assert.ok(
  fs.existsSync(page),
  'console/src/pages/ClientDetailPage.svelte must exist so the reports page is reachable',
);
assert.match(
  content,
  /Monthly Compliance Reports/,
  'console/src/pages/ClientDetailPage.svelte must keep the Monthly Compliance Reports section',
);

console.log('test-6380-reports-page-exists: PASS');
