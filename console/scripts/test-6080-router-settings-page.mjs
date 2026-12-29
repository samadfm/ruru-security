// SPDX-License-Identifier: AGPL-3.0-only
// Router contract: when activePage is settings, App.svelte renders
// SettingsPage. Fails if the SettingsPage import or its render in the
// else branch is removed.
import assert from 'node:assert/strict';
import { readFileSync } from 'fs';
import { join } from 'path';

const APP = join('src', 'App.svelte');

function main() {
  const app = readFileSync(APP, 'utf-8');

  assert.ok(
    app.includes("import SettingsPage from './pages/SettingsPage.svelte';"),
    'App.svelte must import SettingsPage from ./pages/SettingsPage.svelte',
  );

  assert.ok(
    app.includes('<SettingsPage'),
    'App.svelte must render SettingsPage in the settings branch',
  );
}

main();

console.log('PASS: App.svelte renders SettingsPage when activePage is settings');
