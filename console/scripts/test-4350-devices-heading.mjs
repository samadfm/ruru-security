// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the devices page still shows its page heading.
// Fails if the PageHeader title is removed from DevicesPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/DevicesPage.svelte'), 'utf8');

assert.match(page, /title="Enrolled Endpoints"/, 'Devices heading missing from DevicesPage.svelte');

console.log('test-4350-devices-heading: PASS');
