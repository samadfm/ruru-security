// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the settings SSO source still exposes the provider save button label.
// Fails if the Save SSO settings (Passkey required) button label is removed from console/src/pages/SettingsPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/SettingsPage.svelte'), 'utf8');

assert.match(page, /Save SSO settings \(Passkey required\)/, 'SSO provider save button label missing from settings page');

console.log('test-5290-settings-oidc: PASS');
