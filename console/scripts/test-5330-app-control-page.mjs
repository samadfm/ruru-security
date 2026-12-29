// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the Application control page Add entry button label must be
// present in the page source. Removing the button or its label fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, 'src', 'pages', 'ProtectionApplicationControlPage.svelte');
const content = fs.readFileSync(file, 'utf8');

assert.ok(
  content.includes('>Add entry</Button>'),
  `${file} must contain the Add entry button label`,
);

assert.ok(
  content.includes('onclick={openAddEntryModal}'),
  `${file} Add entry button must call openAddEntryModal`,
);

console.log('test-5330-app-control-page: PASS');
