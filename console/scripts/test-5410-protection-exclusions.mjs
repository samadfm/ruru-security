// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the protection overview page must keep its Exclusions section,
// and the exclusions page must keep its title, so admins can still reach
// Defender path, extension and process exclusions. Fails if either is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function check(file, needle, message) {
  const content = fs.readFileSync(path.join(root, file), 'utf8');
  assert.ok(
    content.includes(needle),
    `${file} must keep ${message}`,
  );
  console.log(`PASS: ${file} keeps ${message}`);
}

check(
  'src/pages/ProtectionPage.svelte',
  "label: 'Exclusions'",
  "the Exclusions section on the protection overview page",
);

check(
  'src/pages/ProtectionExclusionsPage.svelte',
  'title="Exclusions"',
  "the Exclusions page title",
);

console.log('test-5410-protection-exclusions: PASS');
process.exit(0);
