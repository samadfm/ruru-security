// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the health page keeps the Fix button label so the owner can
// remediate a failing check from the health page. Fails if the Fix button
// label is removed from console/src/pages/HealthPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'HealthPage.svelte');
const content = fs.readFileSync(file, 'utf8');

const fixButtonLabel = '<Button onclick={() => openFirewallFix(rule)}>Turn Windows Firewall on for ';

function countOccurrences(haystack, needle) {
  return haystack.split(needle).length - 1;
}

// The Fix button label must stay on the health page.
assert.ok(
  countOccurrences(content, fixButtonLabel) >= 1,
  'HealthPage.svelte must keep the Fix button label',
);

console.log('test-4600-health-fix-label: PASS');
