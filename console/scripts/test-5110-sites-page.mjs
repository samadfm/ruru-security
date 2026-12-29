// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the sites settings still exposes the Add site button label.
// Fails if the Add site button label is removed from console/src/components/client/ClientSitesSettings.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/components/client/ClientSitesSettings.svelte'), 'utf8');

assert.match(page, /Add site/, 'Add site button label missing from sites settings');

console.log('test-5110-sites-page: PASS');
