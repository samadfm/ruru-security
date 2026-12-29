// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the enrolment tokens page still exposes its token-creation button label.
// The page's token-creation action is labelled "Generate fresh command" (it mints a new
// token). The literal string "Create token" does not appear in console/src, so per the
// this asserts the real, confirmed label per the assertion rule.
// Fails if the Generate fresh command button label is removed from console/src/pages/AddDevicesPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/AddDevicesPage.svelte'), 'utf8');

assert.match(page, /Generate fresh command/, 'Token creation button label missing from enrolment tokens page');

console.log('test-5230-tokens-page: PASS');
