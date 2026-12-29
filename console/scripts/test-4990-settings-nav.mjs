// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the settings navigation source (settingsNavItems in App.svelte)
// keeps a link to the settings page where the Email sending (SMTP) settings live.
// Fails if the settings navigation no longer reaches the settings page, or if
// the Email sending (SMTP) settings section is removed from SettingsPage.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const app = fs.readFileSync(path.join(root, 'src/App.svelte'), 'utf8');
const settings = fs.readFileSync(path.join(root, 'src/pages/SettingsPage.svelte'), 'utf8');

// settingsNavItems is wired to navigateTo, so a settings item with id 'settings'
// opens the settings page containing the Email sending (SMTP) settings.
assert.match(
  app,
  /settingsNavItems[\s\S]*?navigateTo\(item\.id, item\.key, item\.anchor\)/,
  'settings navigation source must wire settings items to navigateTo',
);
assert.match(
  app,
  /id: 'settings'/,
  'settings navigation source must link to the settings page',
);

// The settings page keeps its Email sending (SMTP) settings section.
assert.match(
  settings,
  /<Card heading="Email sending \(SMTP\)" /,
  'Settings page must keep the Email sending (SMTP) settings section',
);

console.log('test-4990-settings-nav: PASS');
