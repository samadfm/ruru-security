// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the reports page schedule still offers weekly and monthly
// cadence options. Removing either schedule option from the reports page
// source fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const panel = fs.readFileSync(
  path.join(root, 'src', 'components', 'client', 'MonthlyReportSettingsPanel.svelte'),
  'utf8',
);

const options = [
  { value: 'weekly', label: 'Weekly (every Monday)' },
  { value: 'monthly', label: 'Monthly (first day of month)' },
];

for (const option of options) {
  assert.ok(
    panel.includes(`value: '${option.value}'`) && panel.includes(`label: '${option.label}'`),
    'MonthlyReportSettingsPanel must keep the schedule option: ' + option.label,
  );
}

assert.ok(
  panel.includes('Choose a weekly or monthly cadence'),
  'MonthlyReportSettingsPanel must keep the weekly or monthly cadence description',
);

console.log('test-5250-reports-schedule: PASS');
