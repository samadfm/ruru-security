// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the reports page keeps its Download label so admins can
// download a generated monthly report. Fails if the Download label is
// removed from ClientDetailPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/ClientDetailPage.svelte'), 'utf8');

assert.match(page, /Download PDF/, 'Download label missing from reports page');

console.log('test-5470-reports-download: PASS');
