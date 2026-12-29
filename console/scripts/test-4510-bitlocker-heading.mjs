// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the BitLocker section of the device detail page keeps its heading.
// Fails if the BitLocker heading is removed from DeviceDetailPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/DeviceDetailPage.svelte'), 'utf8');

assert.match(page, /<h3>BitLocker recovery keys<\/h3>/, 'BitLocker heading missing from device detail page');

console.log('test-4510-bitlocker-heading: PASS');
