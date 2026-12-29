// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: the tray Scans and Setup tabs render their tab titles so
// owners can tell which page is open. Removing either title fails this test.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

function escapeRegExp(string) {
  return string.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

const root = path.resolve(import.meta.dirname, '..', '..');
const file = path.join(root, 'cmd', 'ruru-tray', 'main_windows.go');
const content = fs.readFileSync(file, 'utf8');

const titleCall = 'a.drawTextWrapped(hdc, a.fontBold, colTeal, rect{x, y, x + w, y + a.scale(30)},';

assert.match(
  content,
  new RegExp(escapeRegExp(titleCall) + ' "Scans"'),
  `${file} must render the Scans tab title`,
);

assert.match(
  content,
  new RegExp(escapeRegExp(titleCall) + ' "Setup"'),
  `${file} must render the Setup tab title`,
);

console.log('test-3790-tray-ui-strings: PASS');
