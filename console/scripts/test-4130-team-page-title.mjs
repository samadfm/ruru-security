// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Team page keeps its page title so admins always know
// which page they are on. The test fails if the title is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'TeamPage.svelte');
const content = fs.readFileSync(file, 'utf8');

const title = 'title="Team and access"';

assert.ok(
  content.includes(title),
  `${file} must render the Team and access page title`,
);

console.log('test-4130-team-page-title: PASS');
