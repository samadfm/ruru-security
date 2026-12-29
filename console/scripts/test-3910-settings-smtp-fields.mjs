// SPDX-License-Identifier: AGPL-3.0-only
// The SMTP advanced fields in SettingsPage.svelte keep their labels
// (SMTP host, Port, SMTP username) so admins can identify each field.
// Fails if any of the labels is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'SettingsPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.match(content, /id="smtp-host"/, 'SettingsPage.svelte must keep the SMTP host input');
assert.match(content, /label="SMTP host"/, 'The SMTP host field must keep its label');
assert.match(content, /id="smtp-port"/, 'SettingsPage.svelte must keep the SMTP port input');
assert.match(content, /label="Port"/, 'The SMTP port field must keep its label');
assert.match(content, /id="smtp-user"/, 'SettingsPage.svelte must keep the SMTP username input');
assert.match(content, /label="SMTP username \(optional\)"/, 'The SMTP username field must keep its label');

console.log('test-3910-settings-smtp-fields: PASS');
