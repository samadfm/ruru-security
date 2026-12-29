// SPDX-License-Identifier: AGPL-3.0-only
// The Send test email flow must always
// show a visible result banner: green "Delivered" on success, red with the
// server error on failure, and "Sending test email..." while waiting.
// Fails if the fix is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'SettingsPage.svelte');
const content = fs.readFileSync(file, 'utf8');

// handleTestSMTP must exist
assert.ok(
  content.includes('async function handleTestSMTP'),
  'SettingsPage.svelte must declare handleTestSMTP'
);

// Extract the handleTestSMTP function body
const testStart = content.indexOf('async function handleTestSMTP');
const testNext = content.indexOf('async function', testStart + 1);
const testBlock = testNext === -1 ? content.slice(testStart) : content.slice(testStart, testNext);

// Success banner must say "Delivered to <recipient>"
assert.match(
  testBlock,
  /smtpTestOk = `Test passed\. Delivered to \$\{res\.to\}\.`/,
  'handleTestSMTP must show a green "Delivered to X" success banner'
);

// Error banner must surface the server error text
assert.match(
  testBlock,
  /smtpTestErr = `Test failed\./,
  'handleTestSMTP must show the server error text in the red banner'
);

// The page must show "Sending test email..." while the test is running
assert.match(
  content,
  /Sending test email/,
  'SettingsPage must show "Sending test email..." while the test runs'
);

// The sending banner must be gated on the testing state
assert.match(
  content,
  /\{#if testing && !notice && !errMsg\}/,
  'Sending test email banner must show only while testing and no result yet'
);

// Button must have a busy state while the request runs
assert.match(
  content,
  /loading=\{testing\}/,
  'Send test email button must have a busy (loading) state while testing'
);

console.log('SMTP test result banner checks passed.');
