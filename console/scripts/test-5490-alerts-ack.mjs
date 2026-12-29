// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Alerts page still shows the Acknowledge label on its
// acknowledge button so an open alert can be acknowledged from the drawer.
// Fails if the Acknowledge label is removed from console/src/pages/AlertsPage.svelte.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'AlertsPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.ok(
  content.includes('Acknowledge alert'),
  `${file} must keep the Acknowledge label on the acknowledge button`,
);

console.log('test-5490-alerts-ack: PASS');
