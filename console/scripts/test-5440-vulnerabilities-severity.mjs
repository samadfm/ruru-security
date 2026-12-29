// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the Vulnerabilities page keeps a severity column or severity
// filter so administrators can triage CVEs by severity. Fails if the severity
// column or filter is removed from the page source.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/VulnerabilitiesPage.svelte'), 'utf8');

assert.ok(
  page.includes("key: 'severity', label: 'Severity'") || page.includes('severityFilter'),
  'VulnerabilitiesPage.svelte must keep a severity column or a severity filter',
);

console.log('test-5440-vulnerabilities-severity: PASS');
