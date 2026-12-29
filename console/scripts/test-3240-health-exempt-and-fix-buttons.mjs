// SPDX-License-Identifier: AGPL-3.0-only
// Health page keeps the Record exemption button with its title and the
// Windows Firewall fix button. Fails if either is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'HealthPage.svelte');
const content = fs.readFileSync(file, 'utf8');

const exemptLabel = '>Record exemption</Button>';
const exemptTitle = 'title="Record a temporary exemption that hides this failing check for a chosen time."';
const exemptAction = 'onclick={() => openExemptModal(rule)}';
const fixLabel = '>Turn Windows Firewall on for ';
const fixAction = 'onclick={() => openFirewallFix(rule)}';

function countOccurrences(haystack, needle) {
  return haystack.split(needle).length - 1;
}

// Both exemption action buttons keep their label.
assert.strictEqual(
  countOccurrences(content, exemptLabel),
  2,
  'HealthPage.svelte must label both Exempt buttons "Record exemption"',
);

// Both exemption action buttons keep their title attribute.
assert.strictEqual(
  countOccurrences(content, exemptTitle),
  2,
  'HealthPage.svelte must set the exemption title on both Exempt buttons',
);

// Neither exemption action button may be removed.
assert.strictEqual(
  countOccurrences(content, exemptAction),
  2,
  'HealthPage.svelte must keep both Exempt action buttons',
);

// The Windows Firewall fix button label must stay on failing firewall rules.
assert.ok(
  countOccurrences(content, fixLabel) >= 1,
  'HealthPage.svelte must keep the Windows Firewall fix button label',
);

// The Windows Firewall fix button action must stay in place.
assert.ok(
  countOccurrences(content, fixAction) >= 1,
  'HealthPage.svelte must keep the Windows Firewall fix button action',
);

console.log('test-3240-health-exempt-and-fix-buttons: PASS');
