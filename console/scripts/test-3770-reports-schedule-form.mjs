// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the monthly compliance reports schedule form keeps its field
// labels. Removing a label from the reports page source fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const panel = fs.readFileSync(
  path.join(root, 'src', 'components', 'client', 'MonthlyReportSettingsPanel.svelte'),
  'utf8',
);

const labels = [
  'label="Enabled"',
  'label="Report cadence"',
  'label="Day of month"',
  'label="Detail level"',
  'Recipients',
  'label="Use Company branding"',
];

for (const label of labels) {
  assert.ok(
    panel.includes(label),
    'MonthlyReportSettingsPanel must keep the schedule form field label: ' + label,
  );
}

console.log('test-3770-reports-schedule-form: PASS');
