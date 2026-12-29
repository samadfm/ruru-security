// SPDX-License-Identifier: AGPL-3.0-only
// The SMTP card shows a one line hint when the provider is Other, telling the
// owner where to find host and port. Fails if the hint line is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const pageSrc = fs.readFileSync(path.join(root, 'src', 'pages', 'SettingsPage.svelte'), 'utf8');

const hint = 'Use the host and port your email provider documents, usually port 587 with STARTTLS.';
assert.ok(pageSrc.includes(hint), 'SettingsPage.svelte must include the Other provider SMTP hint');

assert.ok(
  pageSrc.includes("{#if preset === 'generic'}"),
  'SettingsPage.svelte must only show the Other provider hint when the provider is Other',
);

const hintPos = pageSrc.indexOf(hint);
const selectPos = pageSrc.indexOf('id="smtp-preset"');
assert.ok(selectPos !== -1, 'Email provider select must be present');
assert.ok(hintPos > selectPos, 'Other provider hint must sit below the email provider select');

console.log('SMTP Other provider hint checks passed.');
