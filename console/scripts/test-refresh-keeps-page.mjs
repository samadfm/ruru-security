// SPDX-License-Identifier: AGPL-3.0-only
// A browser refresh keeps the page the person was on instead of going back to
// the dashboard. The page is remembered in session storage and restored after
// the session check, and pages that need a selected item are never restored.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const src = fs.readFileSync(path.join(root, 'src/App.svelte'), 'utf8');

assert.ok(src.includes("const LAST_PAGE_KEY = 'ruru.lastPage';"), 'page storage key must exist');
assert.ok(src.includes('rememberPage(page, navKey ?? page);'), 'navigateTo must remember the page');
assert.ok(src.includes('restoreRememberedPage();'), 'the saved page must be restored on load');
for (const id of ['client-detail', 'device-detail', 'add-devices', 'home-customer']) {
  assert.ok(
    src.includes(`'${id}',`),
    `${id} must be listed as not restorable because it needs a selected item`,
  );
}
const restoreIdx = src.indexOf('restoreRememberedPage();');
const refreshIdx = src.indexOf('await refreshAllData();', restoreIdx);
assert.ok(restoreIdx !== -1 && refreshIdx > restoreIdx, 'restore must run before the data refresh');

console.log('test-refresh-keeps-page: PASS');