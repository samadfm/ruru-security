// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the BitLocker page still shows its recovery key label.
// Fails if the recovery key label is removed from the BitLocker key reveal component.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const reveal = fs.readFileSync(path.join(root, 'src/lib/ui/BitlockerKeyReveal.svelte'), 'utf8');

assert.match(reveal, /Recovery key for/, 'Recovery key label missing from BitLocker page');

console.log('test-5320-bitlocker-page: PASS');
