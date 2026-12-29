// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Team page invite form keeps its Invite button and role select.
// Removing either one fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/TeamPage.svelte'), 'utf8');

// The invite form keeps its submit button labelled Create 48-hour invitation.
assert.match(
  page,
  /type="submit"/,
  'TeamPage.svelte must keep the Invite submit button in the invite form',
);
assert.match(
  page,
  /Create 48-hour invitation/,
  'TeamPage.svelte must keep the Create 48-hour invitation button label',
);

// The role select keeps its id and Role label.
assert.match(
  page,
  /id="inv-role"/,
  'TeamPage.svelte must keep the role select in the invite form',
);
assert.match(
  page,
  /label="Role"/,
  'TeamPage.svelte must keep the Role label on the role select',
);

console.log('test-3580-team-page-invite: PASS');
