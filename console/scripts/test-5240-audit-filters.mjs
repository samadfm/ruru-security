// SPDX-License-Identifier: AGPL-3.0-only
// The audit log page keeps its search filter so admins can narrow the log
// by person or action. Fails if the filter control is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'ActivityPage.svelte');
const content = fs.readFileSync(file, 'utf8');

// The search input filters the audit log by person, action, email or target.
assert.ok(
  content.includes('id="activity-search"'),
  `${file} must keep the activity search input filter: id="activity-search"`,
);
assert.ok(
  content.includes('label="Search activity"'),
  `${file} must label the activity search filter: Search activity`,
);
assert.ok(
  content.includes('bind:value={filter}'),
  `${file} must bind the activity search filter to its state`,
);

// The search covers the action and actor columns of each audit entry.
assert.ok(
  content.includes('entry.action'),
  `${file} must filter the audit log by entry action`,
);
assert.ok(
  content.includes('entry.actor'),
  `${file} must filter the audit log by actor`,
);

console.log('test-5240-audit-filters: PASS');
