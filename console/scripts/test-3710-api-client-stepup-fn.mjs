// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the passkey step-up functions must stay exported from
// console/src/lib/api.ts so the step-up flow can call them. Fails if either
// export is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const apiSrc = fs.readFileSync(path.join(root, 'src/lib/api.ts'), 'utf8');

assert.match(apiSrc, /^export async function performPasskeyStepUp\(/m, 'api.ts must export performPasskeyStepUp');
assert.match(apiSrc, /^export async function getBrowserPasskeyAssertion\(/m, 'api.ts must export getBrowserPasskeyAssertion');

console.log('performPasskeyStepUp and getBrowserPasskeyAssertion are still exported from api.ts.');
