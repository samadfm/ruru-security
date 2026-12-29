// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the device software page keeps its Install label on
// available catalogue packages so an admin can install vetted software.
// Removing the Install button label fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/DeviceDetailPage.svelte'), 'utf8');

assert.match(
  page,
  />\s*Install\s*<\/Button>/,
  'DeviceDetailPage.svelte software tab must render an Install button for available catalogue packages',
);

console.log('test-4640-software-install-label: PASS');
