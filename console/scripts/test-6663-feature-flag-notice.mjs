// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: after a feature flag is saved in Settings, the notice tells
// the Owner the sidebar updated now, no reload needed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const settings = fs.readFileSync(path.join(root, 'src', 'pages', 'SettingsPage.svelte'), 'utf8');

assert.ok(settings.includes('The sidebar updated now, no reload needed.'), 'feature flag saved notice must include the sidebar updated sentence');
assert.ok(
  settings.indexOf('The sidebar updated now, no reload needed.') > settings.indexOf('ffNotice ='),
  'the sidebar sentence must be part of the saved feature flag notice',
);

console.log('test-6663-feature-flag-notice: PASS');
