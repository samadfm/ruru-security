// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the update rings page still exposes its Create ring button label.
// Fails if the Create Ring label is removed from console/src/pages/PatchesPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/PatchesPage.svelte'), 'utf8');

assert.match(page, /<h3>Update Rings<\/h3>/, 'Update Rings heading missing from update rings page');
assert.match(page, /Create Ring/, 'Create ring button label missing from update rings page');

console.log('test-5420-update-rings-page: PASS');
