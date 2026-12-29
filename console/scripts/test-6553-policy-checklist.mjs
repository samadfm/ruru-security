// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the Client overview setup checklist hides "Assign a policy"
// when the Client already has a policy assigned, and loads policy data on
// the overview tab so the checklist can read it.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(
  path.join(root, 'src', 'pages', 'ClientDetailPage.svelte'),
  'utf8',
);

// The Assign a policy checklist item must be hidden when a policy is assigned.
assert.match(
  page,
  /\{#if !policy\}[\s\S]*?<strong>Assign a policy<\/strong>[\s\S]*?\{\/if\}/,
  'ClientDetailPage must hide the Assign a policy checklist item when a policy is already assigned',
);

// Policy data must be loaded on the overview tab so the checklist can read it.
assert.match(
  page,
  /activeTab === 'overview'[\s\S]*?loadPolicy\(\)/,
  'ClientDetailPage must load policy data on the overview tab',
);

console.log('test-6553-policy-checklist: PASS');
