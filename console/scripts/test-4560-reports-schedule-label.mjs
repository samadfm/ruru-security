// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the reports page keeps its schedule label so admins can see
// when monthly compliance reports run. Fails if the label is removed from
// ClientDetailPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'ClientDetailPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.ok(
  content.includes('Reports are scheduled to run on day'),
  `${file} must keep the reports schedule label`,
);

console.log('test-4560-reports-schedule-label: PASS');
