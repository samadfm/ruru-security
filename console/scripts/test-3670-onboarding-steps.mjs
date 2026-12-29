// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const dashboardSrc = fs.readFileSync(path.join(root, 'src/pages/DashboardPage.svelte'), 'utf8');

assert.match(dashboardSrc, /title: 'Create your first Client'/);
assert.match(dashboardSrc, /title: 'Enroll your first device'/);
assert.match(dashboardSrc, /title: 'Set up email and alerts'/);
assert.match(dashboardSrc, /title: 'Check device posture and send a test alert'/);

console.log('3670 Onboarding checklist step labels present.');
