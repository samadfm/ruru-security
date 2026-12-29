// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the dashboard KPI cards keep their labels. Fails if the
// Offline over 24 hours, Pending approvals or Updates waiting card label is
// removed from DashboardPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'DashboardPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.ok(
  content.includes('>Offline over 24 hours</div>'),
  `${file} must keep the Offline over 24 hours KPI card label`,
);
assert.ok(
  content.includes('>Pending approvals</div>'),
  `${file} must keep the Pending approvals KPI card label`,
);
assert.ok(
  content.includes('>Updates waiting</div>'),
  `${file} must keep the Updates waiting KPI card label`,
);

console.log('test-6594-dashboard-kpi-cards: PASS');
