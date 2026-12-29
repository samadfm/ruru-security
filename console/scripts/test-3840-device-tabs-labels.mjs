// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'DeviceDetailPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.match(content, /label: 'Overview & Health'/, 'DeviceDetailPage.svelte keeps the Overview tab label');
assert.match(content, /label: `Software \(/, 'DeviceDetailPage.svelte keeps the Software tab label');

console.log('test-3840-device-tabs-labels: PASS');
