// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the home customers page still exposes the Add customer button label.
// Fails if the Add customer button label is removed from console/src/pages/HomePage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/HomePage.svelte'), 'utf8');

assert.match(page, /Add customer/, 'Add customer button label missing from home customers page');

console.log('test-5430-home-customers-page: PASS');
