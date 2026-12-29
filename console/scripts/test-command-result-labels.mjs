// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: a refused signed command is shown as refused, with a plain hint, never as cancelled.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const lib = fs.readFileSync(path.join(root, 'src/lib/commandResult.ts'), 'utf8');
const page = fs.readFileSync(path.join(root, 'src/pages/DeviceDetailPage.svelte'), 'utf8');

assert.match(lib, /case 'refused': return 'Refused by the computer'/);
assert.match(lib, /case 'cancelled': return 'Cancelled by an admin'/);
assert.match(lib, /no pinned root/);
assert.match(lib, /Client Features tab/);
assert.ok(page.includes("from '../lib/commandResult'"), 'device page must import the result helper');
assert.equal(page.split('{r.status} at {r.reported_at}').length - 1, 0, 'raw status text must not be shown');
assert.ok(page.split('commandRefusalHint(r.detail)').length - 1 >= 4, 'every result list shows the hint');
console.log('command result labels ok');