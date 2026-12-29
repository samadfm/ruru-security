// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Vulnerabilities page keeps its page heading so the
// page stays identifiable. Fails if the heading is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'VulnerabilitiesPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.ok(
  content.includes('title="Vulnerability Management"'),
  `${file} must render the Vulnerability Management page heading`,
);

console.log('test-4280-vulnerabilities-heading: PASS');
