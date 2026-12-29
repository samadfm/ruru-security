// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: AccountPage glass-grid-4 KPI cards must allow grid items to
// shrink below content size so long text wraps normally instead of one letter
// per line. Follows the same min-width: 0 pattern as HealthPage .rule-main.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const account = fs.readFileSync(path.join(root, 'src', 'pages', 'AccountPage.svelte'), 'utf8');

// AccountPage must set min-width: 0 on glass-grid-4 grid items so they can
// shrink and text wraps at word boundaries.
assert.ok(
  /\.glass-grid-4\s*>\s*\.glass-surface-dense\s*\{\s*min-width:\s*0/.test(account),
  'AccountPage must set min-width: 0 on .glass-grid-4 > .glass-surface-dense so long text wraps normally',
);

console.log('test-6540-account-text-wrap: PASS');
