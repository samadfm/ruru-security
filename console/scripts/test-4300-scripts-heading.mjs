// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the scripts page still shows its page heading.
// Fails if the PageHeader title is removed from ScriptLibraryPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/ScriptLibraryPage.svelte'), 'utf8');

assert.match(page, /title="Script library"/, 'Script library heading missing from ScriptLibraryPage.svelte');

console.log('test-4300-scripts-heading: PASS');
