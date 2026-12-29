// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the Settings page file still exists under console/src/pages
// and App.svelte still imports and renders it, so the Settings page stays
// reachable from the console shell. Fails if the page file, the import, or
// the render reference is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = path.join(root, 'src', 'pages', 'SettingsPage.svelte');
const app = path.join(root, 'src', 'App.svelte');

assert.ok(
  fs.existsSync(page),
  'console/src/pages/SettingsPage.svelte must exist so the Settings page is reachable',
);

const appSrc = fs.readFileSync(app, 'utf8');
assert.ok(
  appSrc.includes("import SettingsPage from './pages/SettingsPage.svelte';"),
  'App.svelte must import SettingsPage from ./pages/SettingsPage.svelte',
);
assert.ok(
  appSrc.includes('<SettingsPage'),
  'App.svelte must render SettingsPage so the Settings page is reachable',
);

console.log('test-6461-settings-page: PASS');
