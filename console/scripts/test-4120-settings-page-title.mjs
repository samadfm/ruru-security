// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Settings page must keep its page title so admins
// always know which page they are on. Fails if the title is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'SettingsPage.svelte');
const content = fs.readFileSync(file, 'utf8');

const title = 'title="Server and email settings"';

assert.ok(
  content.includes(title),
  `${file} must render the Server and email settings page title`,
);

console.log('test-4120-settings-page-title: PASS');
