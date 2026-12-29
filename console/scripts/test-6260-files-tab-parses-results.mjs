// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the device Files tab must fill its table from the newest
// file.browse result instead of keeping an empty list.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = dirname(fileURLToPath(import.meta.url));
const page = readFileSync(join(dir, '..', 'src', 'pages', 'DeviceDetailPage.svelte'), 'utf8');

assert.doesNotMatch(page, /let fileEntries = \$state</);
assert.match(page, /let fileEntries = \$derived\.by\(/);
assert.match(page, /resultsFor\(\['file\.browse'\]\)\[0\]/);
assert.match(page, /line\.split\('\\t'\)/);
console.log('test-6260-files-tab-parses-results: PASS');
