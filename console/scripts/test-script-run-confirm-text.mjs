// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const pageSrc = fs.readFileSync(path.join(root, 'src/pages/ScriptLibraryPage.svelte'), 'utf8');

assert.match(pageSrc, /Run script/, 'Run script button must remain');
const confirmText = 'This script runs after you approve with your passkey.';
assert.match(
  pageSrc,
  /This script runs after you approve with your passkey\./,
  'Run script confirm text must exist'
);

const confirmIndex = pageSrc.indexOf(confirmText);
const buttonIndex = pageSrc.indexOf('<Button', confirmIndex);
assert.ok(confirmIndex !== -1, 'Confirm text must be present');
assert.ok(buttonIndex !== -1, 'Run button must follow the confirm text');
assert.ok(confirmIndex < buttonIndex, 'Confirm text must appear above the Run button');

console.log('Script run confirm text above the Run button checks passed.');
