// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the health page keeps its Fix button label so the owner can
// remediate a failing check. Fails if the Fix button label is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const page = fs.readFileSync(path.join(root, 'src/pages/HealthPage.svelte'), 'utf8');

assert.match(page, /actionLabel="Turn Windows Firewall on"/, 'Fix button label missing from health page');

console.log('test-4980-health-page: PASS');
