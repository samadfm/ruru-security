// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the dashboard Key fleet metrics row keeps its labels
// (Offline over 24 hours, Pending approvals, Updates waiting) and the page
// uses $derived.by instead of the forbidden $derived(() => ...) form.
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
assert.ok(
  !content.includes('$derived(() =>'),
  `${file} must not use the forbidden $derived(() => ...)`,
);

console.log('test-6610-dashboard-kpis: PASS');
