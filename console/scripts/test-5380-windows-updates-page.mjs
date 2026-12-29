// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the Windows Update section of the device detail page keeps its Install button label.
// Fails if the Install label is removed from console/src/pages/DeviceDetailPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/DeviceDetailPage.svelte'), 'utf8');

assert.match(page, /Install update/, 'Install label missing from Windows Update section');

console.log('test-5380-windows-updates-page: PASS');
