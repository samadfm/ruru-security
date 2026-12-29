// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Team settings page keeps its page heading so admins
// know what the page is for. Fails if the PageHeader title is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/TeamPage.svelte'), 'utf8');

assert.match(
  page,
  /title="Team and access"/,
  'TeamPage.svelte must keep the Team and access heading',
);

console.log('test-4420-team-heading: PASS');
