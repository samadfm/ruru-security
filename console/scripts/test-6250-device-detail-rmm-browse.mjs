// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the device detail files tab triggers an RMM file browse
// through ruruApi.rmmBrowseFiles. Removing the call or its arguments fails
// this test.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/DeviceDetailPage.svelte'), 'utf8');
const api = fs.readFileSync(path.join(root, 'src/lib/api.ts'), 'utf8');

assert.match(
  page,
  /async function triggerBrowseFiles\(\): Promise<void>/,
  'DeviceDetailPage.svelte must declare triggerBrowseFiles'
);

assert.match(
  page,
  /await ruruApi\.rmmBrowseFiles\(clientId, \{/,
  'DeviceDetailPage.svelte must call ruruApi.rmmBrowseFiles with clientId'
);

assert.match(page, /targets: \[device\.id\],/,
  'rmmBrowseFiles must target the current device');

assert.match(page, /path: filePath,/,
  'rmmBrowseFiles must pass the file path');

assert.match(page, /void pollRMMResults\(\)/,
  'browse files must poll for results after the command is sent');

assert.match(api, /rmmBrowseFiles: async \(clientId: string, payload: \{/,
  'src/lib/api.ts must define rmmBrowseFiles'
);

console.log('device detail rmm browse files contract checks passed.');
