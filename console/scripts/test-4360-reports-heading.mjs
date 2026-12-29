// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the reports page keeps its heading so admins always know
// which page they are on. Fails if the heading is removed from
// ClientDetailPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'ClientDetailPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.match(
  content,
  /<h3>Monthly Compliance Reports<\/h3>/,
  `${file} must render the Monthly Compliance Reports heading`,
);

console.log('test-4360-reports-heading: PASS');
