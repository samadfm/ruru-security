// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const devSrc = fs.readFileSync(path.join(root, 'src/pages/DeviceDetailPage.svelte'), 'utf8');

assert.match(devSrc, /id: 'files', label: 'Files'/, 'DeviceDetailPage lists the Files tab');

console.log('Device detail page lists the Files tab with id files and label Files.');
