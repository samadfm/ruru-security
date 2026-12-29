// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the enrolment tokens section keeps its heading on the add devices page.
// Fails if the Active and recent enrollment tokens heading is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/AddDevicesPage.svelte'), 'utf8');

assert.match(page, /<Card heading="Active and recent enrollment tokens"/, 'Enrolment tokens heading missing from add devices page');

console.log('test-4480-tokens-heading: PASS');
