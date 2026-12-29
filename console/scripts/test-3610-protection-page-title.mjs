// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Protection page must keep its page title text so the
// admin always knows which page they are on. Fails if the title is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'ProtectionPage.svelte');
const content = fs.readFileSync(file, 'utf8');

const title = 'title="Protection overview"';

assert.ok(
  content.includes(title),
  `${file} must render the Protection overview page title`,
);

console.log('test-3610-protection-page-title: PASS');
