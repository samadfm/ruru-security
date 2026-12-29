// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const devSrc = fs.readFileSync(path.join(root, 'src/pages/DeviceDetailPage.svelte'), 'utf8');

assert.match(devSrc, /List services/, 'DeviceDetailPage must keep the List services button text');

console.log('PASS: DeviceDetailPage still shows the List services button.');
