// SPDX-License-Identifier: AGPL-3.0-only
// The Health page exemption button must read "Record exemption" and carry a
// title attribute explaining that an exemption hides a failing check for a
// chosen time. Fails if the label or the title is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'HealthPage.svelte');
const content = fs.readFileSync(file, 'utf8');

const label = '>Record exemption</Button>';
const title = 'title="Record a temporary exemption that hides this failing check for a chosen time."';
const button = 'onclick={() => openExemptModal(rule)}';

function countOccurrences(haystack, needle) {
  return haystack.split(needle).length - 1;
}

// Both exemption action buttons must keep their label.
assert.strictEqual(
  countOccurrences(content, label),
  2,
  'HealthPage.svelte must label both Exempt buttons "Record exemption"',
);

// Both exemption action buttons must keep the title attribute.
assert.strictEqual(
  countOccurrences(content, title),
  2,
  'HealthPage.svelte must set the exemption title on both Exempt buttons',
);

// Neither action button may be removed.
assert.strictEqual(
  countOccurrences(content, button),
  2,
  'HealthPage.svelte must keep both Exempt action buttons',
);

console.log('test-2120-health-exempt-button: PASS');
