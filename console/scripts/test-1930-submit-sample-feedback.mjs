// SPDX-License-Identifier: AGPL-3.0-only
// Verifies the tray Submit sample button shows a short status text after it is
// used, so the click is never silent. Fails if the confirmation is removed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '../..');
const file = path.join(root, 'cmd', 'ruru-tray', 'main_windows.go');
const content = fs.readFileSync(file, 'utf8');

// The Submit sample handler must exist and open the Microsoft page.
assert.ok(
  content.includes('func (a *trayApp) openSubmitSampleURL()'),
  `${file} must declare openSubmitSampleURL`
);

// After opening the sample page the handler must show a short status text so
// the click is never silent.
assert.ok(
  content.includes('"Sample page opened"'),
  `${file} must show the status text "Sample page opened" after opening the sample page`
);

// The status text must be delivered as a native toast so it is visible.
assert.ok(
  content.includes('a.showToast('),
  `${file} must show the status text as a toast`
);

console.log('test-1930-submit-sample-feedback: PASS');
