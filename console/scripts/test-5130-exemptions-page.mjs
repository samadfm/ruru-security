// SPDX-License-Identifier: AGPL-3.0-only
// The Health page exemption button must keep the "Record exemption" label.
// Fails if the label is removed from either of the two exemption buttons.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'HealthPage.svelte');
const content = fs.readFileSync(file, 'utf8');

const label = '>Record exemption</Button>';
const title = 'title="Record a temporary exemption that hides this failing check for a chosen time."';

function countOccurrences(haystack, needle) {
  return haystack.split(needle).length - 1;
}

// Both exemption buttons keep the Record exemption label.
assert.strictEqual(
  countOccurrences(content, label),
  2,
  'HealthPage.svelte must label both Exempt buttons "Record exemption"',
);

// Both exemption buttons keep the title attribute explaining the exemption.
assert.strictEqual(
  countOccurrences(content, title),
  2,
  'HealthPage.svelte must keep the exemption title on both Exempt buttons',
);

console.log('test-5130-exemptions-page: PASS');
