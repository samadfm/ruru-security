// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Health page must keep its page heading. Fails if the
// Business health heading is removed from HealthPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'HealthPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.match(
  content,
  /<PageHeader title="Business health"/,
  `${file} must keep the Business health page heading`,
);

console.log('test-4380-health-heading: PASS');
