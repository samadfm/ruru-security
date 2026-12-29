// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Devices page must keep its page title so the admin
// always knows which page they are on. Fails if the title is removed from
// DevicesPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'DevicesPage.svelte');
const content = fs.readFileSync(file, 'utf8');

const title = 'title="Enrolled Endpoints"';

assert.ok(
  content.includes(title),
  `${file} must render the Enrolled Endpoints page title`,
);

console.log('test-3950-devices-page-title: PASS');
