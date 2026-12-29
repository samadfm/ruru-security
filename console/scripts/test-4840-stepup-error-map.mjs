// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the server error code step_up_verification_failed is mapped to
// plain English in console/src/lib/stepUpError.ts and never surfaces raw. Fails
// if the mapping is removed.
import assert from 'node:assert/strict';
import { stepUpErrorMessage } from '../src/lib/stepUpError.ts';

const rawCode = 'step_up_verification_failed';
const expected =
  'Passkey check failed. Choose your sign in passkey, not the remote actions one, and try again.';

assert.equal(
  stepUpErrorMessage(new Error(rawCode)),
  expected,
  'step_up_verification_failed maps to a plain English message'
);
assert.notEqual(
  stepUpErrorMessage(new Error(rawCode)),
  rawCode,
  'the raw server error code must never reach the user'
);
assert.equal(
  stepUpErrorMessage(new Error('Network timeout.')),
  'Network timeout.',
  'other error messages pass through unchanged'
);

console.log('test-4840-stepup-error-map: PASS');
