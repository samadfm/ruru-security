// SPDX-License-Identifier: AGPL-3.0-only
// The Home page shows a hint under the Add Home customer button telling
// owners that families can also sign up from the website. Fails if the hint
// is removed or moved above the button.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'HomePage.svelte');
const content = fs.readFileSync(file, 'utf8');

const hint = 'Home customers can also sign up from the website.';
const button = 'Add Home customer';

assert.ok(content.includes(button), `${file} must contain the Add Home customer button`);
assert.ok(content.includes(hint), `${file} must contain the hint: ${hint}`);
assert.ok(
  content.indexOf(hint) > content.indexOf(button),
  'the hint must appear under the Add Home customer button',
);

console.log('home customer sign up hint checks passed.');
