// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the Alerts page still exists under console/src/pages.
// Fails if console/src/pages/AlertsPage.svelte is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = path.join(root, 'src', 'pages', 'AlertsPage.svelte');

assert.ok(
  fs.existsSync(page),
  'console/src/pages/AlertsPage.svelte must exist so the Alerts page is reachable',
);
assert.match(
  fs.readFileSync(page, 'utf8'),
  /title="Alerts"/,
  'console/src/pages/AlertsPage.svelte must keep the Alerts page heading',
);

console.log('test-6360-alerts-page-exists: PASS');
