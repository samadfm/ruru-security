// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Health page must keep its "Business health" heading.
// Fails if the heading is removed from console/src/pages/HealthPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'HealthPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.ok(
  content.includes('title="Business health"'),
  `${file} must keep the Business health heading`,
);

console.log('test-4150-health-page-title2: PASS');
