// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the scripts page still exposes the Run script button label.
// Fails if the Run script button label is removed from console/src/pages/ScriptLibraryPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/ScriptLibraryPage.svelte'), 'utf8');

assert.match(page, /Run script/, 'Run script button label missing from scripts page');

console.log('test-5310-scripts-page-run: PASS');
