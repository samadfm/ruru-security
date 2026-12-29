// SPDX-License-Identifier: AGPL-3.0-only
// The Devices page keeps the SPDX licence comment as its first line.
// Fails if the comment is removed or moved away from line one.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src', 'pages', 'DevicesPage.svelte'), 'utf8');
const firstLine = page.split('\n')[0];
assert.equal(
  firstLine,
  '<!-- SPDX-License-Identifier: AGPL-3.0-only -->',
  'Devices page first line must be the SPDX licence comment',
);

console.log('test-6210-devices-page-spdx: Devices page first line is the SPDX comment.');
