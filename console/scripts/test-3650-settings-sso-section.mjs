// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const settingsSrc = fs.readFileSync(path.join(root, 'src/pages/SettingsPage.svelte'), 'utf8');

assert.match(settingsSrc, /<Card heading="Email sending \(SMTP\)" /);
assert.match(settingsSrc, /<Card heading="MSP staff sign in \(OpenID Connect \/ SSO\)"/);
assert.match(settingsSrc, /<Card heading="Public sign up" /);

console.log('3650 Settings page SMTP SSO public sign up section headings present.');
