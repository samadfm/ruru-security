// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the patches page still shows the Approved status label.
// Fails if the Approved label is removed from the patches page source.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const patches = fs.readFileSync(path.join(root, 'src/pages/PatchesPage.svelte'), 'utf8');

assert.match(patches, /label: 'Approved'/, 'Approved label missing from patches page');

console.log('test-5370-patches-page-approve: PASS');
