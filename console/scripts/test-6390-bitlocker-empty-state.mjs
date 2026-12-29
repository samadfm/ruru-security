// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the BitLocker tab empty state must say where keys come from
// and that this screen does not turn BitLocker on.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = dirname(fileURLToPath(import.meta.url));
const page = readFileSync(join(dir, '..', 'src', 'pages', 'DeviceDetailPage.svelte'), 'utf8');

assert.match(page, /Keys appear here only after they are escrowed/);
assert.match(page, /This screen does not turn BitLocker on/);
console.log('test-6390-bitlocker-empty-state: PASS');
