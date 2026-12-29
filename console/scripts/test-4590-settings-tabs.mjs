// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the privacy settings page keeps its setting tab labels.
// Fails if a tab label is removed from PrivacySettingsPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/PrivacySettingsPage.svelte'), 'utf8');

const labels = [
  'Data collected',
  'Data sharing',
  'Retention',
  'Export data',
  'Delete account',
  'Consent history',
];

for (const label of labels) {
  assert.match(page, new RegExp(`label: '${label.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}'`), `Privacy settings tab missing: ${label}`);
}

console.log('test-4590-settings-tabs: PASS');
