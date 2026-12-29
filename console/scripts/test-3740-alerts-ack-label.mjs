// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the acknowledge button on the Alerts page keeps its label
// so operators can identify the action before they click it. Removing the
// button or its label fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'AlertsPage.svelte');
const content = fs.readFileSync(file, 'utf8');

const required = [
  '<Button loading={ackBusy} onclick={() => void acknowledge(selected!)}>Acknowledge alert</Button>',
];

for (const snippet of required) {
  assert.ok(
    content.includes(snippet),
    `${file} must keep the acknowledge button label: ${snippet}`,
  );
}

console.log('test-3740-alerts-ack-label: PASS');
