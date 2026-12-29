// SPDX-License-Identifier: AGPL-3.0-only
// Home portal device actions: the Devices tab offers "Update Windows now" and
// "Remove an app" per computer, both create signed commands via the Home
// portal API with passkey step-up. No Microsoft, Entra, Office 365, Google,
// Bing or Winget wording on Home pages.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../src');
const portal = fs.readFileSync(path.join(ROOT, 'components/HomeCustomerPortal.svelte'), 'utf8');
const api = fs.readFileSync(path.join(ROOT, 'lib/api.ts'), 'utf8');

let failed = false;
function fail(message) {
  console.error(`FAIL: ${message}`);
  failed = true;
}
function present(haystack, needle, where) {
  if (!haystack.includes(needle)) {
    fail(`${where} is missing "${needle}"`);
  }
}

// The Devices tab offers both actions per computer.
present(portal, 'Update Windows now', 'HomeCustomerPortal.svelte Devices tab');
present(portal, 'Remove an app', 'HomeCustomerPortal.svelte Devices tab');
present(portal, 'homePortalUpdateWindows', 'HomeCustomerPortal.svelte update call');
present(portal, 'homePortalRemoveApp', 'HomeCustomerPortal.svelte remove call');
present(portal, 'performHomePasskeyStepUp', 'HomeCustomerPortal.svelte passkey step-up');

// The console API exposes both endpoints plus home step-up.
present(api, 'homePortalUpdateWindows', 'console api.ts');
present(api, 'homePortalRemoveApp', 'console api.ts');
present(api, 'homeStepUpBegin', 'console api.ts');
present(api, 'performHomePasskeyStepUp', 'console api.ts');

// No vendor wording on Home pages.
const FORBIDDEN = [/microsoft/i, /entra/i, /office 365/i, /google/i, /bing/i, /winget/i];
for (const re of FORBIDDEN) {
  const match = portal.match(re);
  if (match) {
    fail(`HomeCustomerPortal.svelte mentions "${match[0]}"`);
  }
}

if (failed) {
  console.error('\nFix the Home portal device actions.');
  process.exit(1);
}

console.log('test-home-portal-device-actions: PASS');
