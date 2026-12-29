// SPDX-License-Identifier: AGPL-3.0-only
// Health page keeps the Fix button text on failing firewall rules so the
// owner can turn Windows Firewall on from the health page. Fails if the Fix
// button text is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'HealthPage.svelte');
const content = fs.readFileSync(file, 'utf8');

const fixButton = '<Button onclick={() => openFirewallFix(rule)}>Turn Windows Firewall on for ';

function countOccurrences(haystack, needle) {
  return haystack.split(needle).length - 1;
}

// The Fix button text must stay on the health page.
assert.ok(
  countOccurrences(content, fixButton) >= 1,
  'HealthPage.svelte must keep the Fix button text',
);

console.log('test-3830-health-fix-button: PASS');
