// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Health page must keep its page title and the Record
// exemption button text. Fails if either is removed from HealthPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'HealthPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.ok(
  content.includes('title="Business health"'),
  `${file} must render the Business health page title`,
);

assert.ok(
  content.includes('>Record exemption</Button>'),
  `${file} must keep the Record exemption button`,
);

console.log('test-3620-health-page-title: PASS');
