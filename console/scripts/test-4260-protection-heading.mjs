// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Protection page heading must be present in the page
// source. Removing the heading fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'ProtectionPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.ok(
  content.includes('title="Protection overview"'),
  `${file} must contain the Protection page heading`,
);

console.log('test-4260-protection-heading: PASS');
