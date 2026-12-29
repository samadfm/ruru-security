// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Add devices page must keep its page heading so operators
// can confirm they are on the right page before preparing an installer. Fails
// if the heading is removed or renamed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'AddDevicesPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.match(
  content,
  /<PageHeader title="Add devices"/,
  'AddDevicesPage.svelte must keep the Add devices page heading',
);

console.log('test-4160-install-page-heading: PASS');
