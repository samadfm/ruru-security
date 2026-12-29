// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Protection page keeps the Active policy template status
// card label so the admin can see the active protection policy at a glance.
// Removing the card or its label fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'ProtectionPage.svelte');
const content = fs.readFileSync(file, 'utf8');

const label = 'Active policy template';

assert.ok(
  content.includes(label),
  `${file} must keep the protection status card label: ${label}`,
);

console.log('test-4630-protection-card: PASS');
