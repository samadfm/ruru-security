// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the Client recipients form keeps its plain-language labels
// with one example line under each unclear field.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const form = fs.readFileSync(
  path.join(root, 'src', 'components', 'client', 'ClientRecipientsSettings.svelte'),
  'utf8',
);

const labels = [
  'label="Email address"',
  'help="Alerts and reports are sent to this address, e.g. admin@example.com."',
  'label="Lowest alert priority to send"',
  'help="Only alerts at this level or higher are sent, e.g. High."',
];

for (const label of labels) {
  assert.ok(
    form.includes(label),
    'ClientRecipientsSettings must keep the plain-language label: ' + label,
  );
}

assert.ok(
  form.includes('<th scope="col">Lowest alert priority</th>'),
  'ClientRecipientsSettings must show the plain-language table column header',
);

console.log('test-6552-recipients-labels: PASS');
