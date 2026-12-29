// SPDX-License-Identifier: AGPL-3.0-only
// Home signup form keeps its submit button and email input and shows a visible
// server error when signup fails. Fails if the submit button, email input, or
// error display is removed from HomePage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'HomePage.svelte');
const content = fs.readFileSync(file, 'utf8');

// The Add Home customer dialog must keep its contact email input.
assert.match(
  content,
  /id="hc-email"/,
  'HomePage.svelte must keep the contact email input in the Add Home customer dialog',
);

// The Add Home customer dialog must keep its submit button.
assert.match(
  content,
  /type="submit"/,
  'HomePage.svelte must keep the submit button in the Add Home customer dialog',
);

// The Add Home customer dialog must show a visible server error when signup fails.
assert.match(
  content,
  /DataState state="error"/,
  'HomePage.svelte must show a visible error when adding a Home customer fails',
);

console.log('test-2980-home-signup-error: PASS');
