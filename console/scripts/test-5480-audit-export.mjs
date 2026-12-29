// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the audit page (ActivityPage.svelte) keeps an action label
// so operators can reload or export the audit log. If an Export or Download
// label exists on the page, this test asserts that label; otherwise it
// asserts the Refresh label. Removing both the Export/Download label and the
// Refresh label fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src/pages/ActivityPage.svelte');
const content = fs.readFileSync(file, 'utf8');

let label = 'Refresh';
if (content.includes('Export')) {
  label = 'Export';
} else if (content.includes('Download')) {
  label = 'Download';
}

assert.ok(
  content.includes(label),
  `${file} must keep the ${label} label on the audit page`,
);

console.log('test-5480-audit-export: PASS');
