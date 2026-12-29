// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Dashboard summary card must keep its Devices online
// label. Removing the label from DashboardPage.svelte fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'DashboardPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.ok(
  content.includes('>Devices online</div>'),
  `${file} must keep the Devices online summary card label`,
);

console.log('test-4620-dashboard-card: PASS');
