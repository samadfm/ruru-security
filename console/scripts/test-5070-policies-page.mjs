// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the policies page keeps its Apply button labels.
// Fails if an Apply button label is removed from console/src/pages/PoliciesPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/PoliciesPage.svelte'), 'utf8');

assert.match(page, /Apply Recommended \(Zero-Breakage SMB\)/, 'Apply Recommended button label missing from policies page');
assert.match(page, /Apply Strict \(High-Security \/ Regulated\)/, 'Apply Strict button label missing from policies page');

console.log('test-5070-policies-page: PASS');
