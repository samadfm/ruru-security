// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the Activity page keeps a plain text filter box over the
// visible rows so admins can search the audit log by person, action, email
// or target. Fails if the filter input or its row filtering is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'ActivityPage.svelte');
const content = fs.readFileSync(file, 'utf8');

// The filter box is a labelled search input bound to filter state.
assert.ok(
  content.includes('id="activity-search"'),
  `${file} must keep the activity filter input id="activity-search"`,
);
assert.ok(
  content.includes('type="search"'),
  `${file} must keep the activity filter input as type="search"`,
);
assert.ok(
  content.includes('label="Search activity"'),
  `${file} must label the activity filter Search activity`,
);
assert.ok(
  content.includes('bind:value={filter}'),
  `${file} must bind the activity filter to its state`,
);

// The visible rows are computed by filtering items so the text search
// narrows the rows shown on the page.
assert.ok(
  content.includes('visible = $derived(items.filter('),
  `${file} must compute visible rows from items with a text filter`,
);
assert.ok(
  content.includes('entry.action') && content.includes('entry.actor'),
  `${file} must filter visible rows by action and actor`,
);
assert.ok(
  content.includes('entry.target') && content.includes('entry.details?.email'),
  `${file} must filter visible rows by target and email`,
);

console.log('test-6615-activity-filter: PASS');
