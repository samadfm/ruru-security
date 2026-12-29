// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the policies page still shows its page heading.
// Fails if the PageHeader title is removed from PoliciesPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/PoliciesPage.svelte'), 'utf8');

assert.match(page, /title="Desired State Policy"/, 'Policies page heading missing from PoliciesPage.svelte');

console.log('test-4330-policies-heading: PASS');
