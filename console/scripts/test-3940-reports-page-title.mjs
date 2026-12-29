// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Reports tab of the client detail page must keep its
// page title so the admin always knows which page they are on. Fails if the
// Reports page title is removed from ClientDetailPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'ClientDetailPage.svelte');
const content = fs.readFileSync(file, 'utf8');

// The Reports page title is rendered in the breadcrumb when the reports tab
// is active: activeTab === 'reports' ? 'Reports' : ...
assert.match(
  content,
  /activeTab === 'reports' \? 'Reports' :/,
  `${file} must render the Reports page title for the reports tab`,
);

console.log('test-3940-reports-page-title: PASS');
