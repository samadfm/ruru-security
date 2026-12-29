// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the patches page still shows its page heading.
// Fails if the PageHeader title is removed from PatchesPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/PatchesPage.svelte'), 'utf8');

assert.match(page, /title="Patch Management"/, 'Patch Management heading missing from PatchesPage.svelte');

console.log('test-4310-patches-heading: PASS');
