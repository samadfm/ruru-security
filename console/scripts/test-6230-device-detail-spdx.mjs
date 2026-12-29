// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: console/src/pages/DeviceDetailPage.svelte must start with the SPDX comment.
// Fails if the SPDX comment is removed or moved from the first line.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/DeviceDetailPage.svelte'), 'utf8');
const firstLine = page.split('\n')[0];

assert.strictEqual(
  firstLine,
  '<!-- SPDX-License-Identifier: AGPL-3.0-only -->',
  'console/src/pages/DeviceDetailPage.svelte first line must be the SPDX comment',
);

console.log('test-6230-device-detail-spdx: PASS - DeviceDetailPage.svelte first line is the SPDX comment');
