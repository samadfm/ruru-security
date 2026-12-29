// SPDX-License-Identifier: AGPL-3.0-only
// A failed passkey step up must show plain English instead of the raw server
// error code. The mapping lives in console/src/lib/stepUpError.ts and is used
// wherever SettingsPage.svelte shows step up errors. Fails if the helper or
// its use in the page is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import { stepUpErrorMessage } from '../src/lib/stepUpError.ts';

const expected =
  'Passkey check failed. Choose your sign in passkey, not the remote actions one, and try again.';

assert.equal(
  stepUpErrorMessage(new Error('step_up_verification_failed')),
  expected,
  'maps the step_up_verification_failed error to plain English'
);

assert.equal(
  stepUpErrorMessage('step_up_verification_failed'),
  expected,
  'maps the raw error code string to plain English'
);

assert.equal(
  stepUpErrorMessage(new Error('Network timeout.')),
  'Network timeout.',
  'passes through other error messages unchanged'
);

assert.equal(
  stepUpErrorMessage(null),
  '',
  'falls back to an empty string for non-error values'
);

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src', 'pages', 'SettingsPage.svelte'), 'utf8');

assert.ok(
  page.includes('stepUpErrorMessage(err)'),
  'SettingsPage.svelte must surface step up errors through the helper'
);
assert.ok(
  page.includes('import { stepUpErrorMessage } from \'../lib/stepUpError\';'),
  'SettingsPage.svelte must import the step up error helper'
);

console.log('test-2550-step-up-error: PASS');
