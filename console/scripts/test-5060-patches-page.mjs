// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the patches page source must keep an Approve button label so
// administrators can approve pending updates. Fails if the label is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/PatchesPage.svelte'), 'utf8');

assert.match(page, /Approve/, 'PatchesPage.svelte must keep an Approve button label');

console.log('test-5060-patches-page: PASS');
