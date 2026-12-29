// SPDX-License-Identifier: AGPL-3.0-only
// Contract check for monthly compliance reports UI.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

const panel = read('src/components/client/MonthlyReportSettingsPanel.svelte');
const clientDetailPage = read('src/pages/ClientDetailPage.svelte');
const api = read('src/lib/api.ts');

// 1. MonthlyReportSettingsPanel exists and has required fields
assert.match(panel, /Monthly compliance report/);
assert.match(panel, /Enabled/);
assert.match(panel, /Report cadence/);
assert.match(panel, /Day of month/);
assert.match(panel, /Detail level/);
assert.match(panel, /Recipients/);
assert.match(panel, /Use Company branding/);

// 2. Panel has proper form bindings
assert.match(panel, /bind:checked=\{settings\.enabled\}/);
assert.match(panel, /bind:value=\{settings\.cadence\}/);
assert.match(panel, /bind:value=\{dayOfMonthStr\}/);
assert.match(panel, /bind:value=\{settings\.detail_level\}/);
assert.match(panel, /bind:checked=\{settings\.msp_branding_override\}/);

// 3. Panel has save and generate buttons
assert.match(panel, /handleSave/);
assert.match(panel, /handleGenerateInterim/);
assert.match(panel, /Save settings/);
assert.match(panel, /Generate now/);

// 4. Panel shows success and error messages
assert.match(panel, /saveSuccess/);
assert.match(panel, /saveErr/);
assert.match(panel, /generateErr/);

// 5. Panel loads data on mount
assert.match(panel, /loadData/);
assert.match(panel, /getMonthlyReportSettings/);
assert.match(panel, /listClientRecipients/);

// 6. Panel updates parent on save
assert.match(panel, /await onSaved\(\)/);

// 7. ClientDetailPage loads monthly report settings when Reports tab selected
assert.match(clientDetailPage, /loadMonthlyReportSettings/);
assert.match(clientDetailPage, /activeTab === 'reports'/);
assert.match(clientDetailPage, /activeSettingsTab === 'reports'/);

// 8. ClientDetailPage shows Configure button when reports not enabled
assert.match(clientDetailPage, /Configure monthly reports/);
assert.match(clientDetailPage, /activeTab = 'settings'/);
assert.match(clientDetailPage, /activeSettingsTab = 'reports'/);

// 9. API has required functions
assert.match(api, /getMonthlyReportSettings/);
assert.match(api, /updateMonthlyReportSettings/);
assert.match(api, /generateMonthlyInterimReport/);
assert.match(api, /listMonthlyReportSnapshots/);

// 10. API updateMonthlyReportSettings sends correct payload
assert.match(api, /enabled: boolean/);
assert.match(api, /cadence: 'monthly' \| 'weekly'/);
assert.match(api, /day_of_month: number/);
assert.match(api, /detail_level: 'executive' \| 'technical'/);
assert.match(api, /recipient_ids: string\[\]/);
assert.match(api, /msp_branding_override: boolean/);

console.log('test-monthly-reports-ui: PASS');