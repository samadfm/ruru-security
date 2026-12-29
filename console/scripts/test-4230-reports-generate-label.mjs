// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the reports page keeps the label on the button that
// generates a report on demand. Removing the Generate report label from the
// reports page source fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/components/client/MonthlyReportSettingsPanel.svelte'), 'utf8');

assert.match(page, /Generate now/, 'reports page must keep the Generate report label on the generate button');

console.log('test-4230-reports-generate-label: PASS');
