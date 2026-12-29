// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const settingsSrc = fs.readFileSync(path.join(root, 'src/pages/SettingsPage.svelte'), 'utf8');

assert.match(settingsSrc, /<Card heading="Feature flags: preview and beta features" /);
assert.match(settingsSrc, /glass-feature-flags-grid/);
assert.match(settingsSrc, /glass-feature-flag-card/);
assert.match(settingsSrc, /feature-flag-\$\{meta\.key\}/);

console.log('3810 Settings page feature flag toggles section present.');
