// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the alerts page still shows its page heading.
// Fails if the Alerts heading is removed from AlertsPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/AlertsPage.svelte'), 'utf8');

assert.match(page, /title="Alerts"/, 'Alerts heading missing from AlertsPage.svelte');

console.log('test-4370-alerts-heading: PASS');
