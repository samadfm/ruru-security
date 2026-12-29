// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Alerts page must keep its page title so the admin
// always knows which page they are on. Fails if the title is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'AlertsPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.ok(
  content.includes('title="Alerts"'),
  `${file} must render the Alerts page title`,
);

console.log('test-3930-alerts-page-title: PASS');
