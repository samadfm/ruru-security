// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Team page invite form keeps its submit button labelled
// "Create 48-hour invitation". Fails if the button or the label is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/TeamPage.svelte'), 'utf8');

// The invite form keeps its submit button.
assert.match(
  page,
  /type="submit"/,
  'TeamPage.svelte must keep the submit button in the invite form',
);

// The Invite button label must stay in sentence case.
assert.match(
  page,
  /Create 48-hour invitation/,
  'TeamPage.svelte must keep the Invite button label Create 48-hour invitation',
);

console.log('test-5090-team-page: PASS');
