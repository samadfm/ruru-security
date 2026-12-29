// SPDX-License-Identifier: AGPL-3.0-only
// Settings page: the Preview & Beta features card must mention feature flags
// so owners can find the flag controls. Fails if removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const settings = fs.readFileSync(path.join(root, 'src/pages/SettingsPage.svelte'), 'utf8');

assert.match(
  settings,
  /feature flag/,
  'SettingsPage.svelte must mention feature flags',
);

console.log('test-5930-settings-heading: PASS');
