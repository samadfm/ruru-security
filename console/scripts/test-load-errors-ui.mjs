// SPDX-License-Identifier: AGPL-3.0-only
// Contract check for T-070-9: Load error reasons shown on protection pages.
// Verifies the shared LoadError component exists, is exported, and is used
// on the Web filter, Firewall, ASR, and Device control pages.

import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const uiDir = path.join(root, 'src/lib/ui');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

const failures = [];

function check(condition, message) {
  if (!condition) {
    failures.push(message);
  }
}

// 1. LoadError component file exists
const loadErrorPath = path.join(uiDir, 'LoadError.svelte');
check(fs.existsSync(loadErrorPath), 'Missing console/src/lib/ui/LoadError.svelte');

// 2. LoadError is exported from the UI barrel
const indexContent = read('src/lib/ui/index.ts');
check(/export \{ default as LoadError \} from '\.\/LoadError\.svelte'/.test(indexContent),
  'LoadError not exported from console/src/lib/ui/index.ts');

// 3. LoadError component accepts status, message, onRetry props
const loadErrorContent = read('src/lib/ui/LoadError.svelte');
check(/status:\s*number\s*\|\s*null/.test(loadErrorContent), 'LoadError missing status prop');
check(/message:\s*string/.test(loadErrorContent), 'LoadError missing message prop');
check(/onRetry:\s*\(\)\s*=>\s*void/.test(loadErrorContent), 'LoadError missing onRetry prop');
check(/Could not load/.test(loadErrorContent), 'LoadError missing "Could not load" heading');
check(/Retry/.test(loadErrorContent), 'LoadError missing Retry button');

// 4. api.ts attaches HTTP status to thrown errors
const apiContent = read('src/lib/api.ts');
check(/\.status\s*=\s*response\.status/.test(apiContent),
  'api.ts does not attach HTTP status to thrown errors');

// 5. The 4 protection pages use LoadError
const pages = [
  'src/pages/ProtectionWebFilteringPage.svelte',
  'src/pages/ProtectionFirewallPage.svelte',
  'src/pages/ProtectionAsrPage.svelte',
  'src/pages/ProtectionDeviceControlPage.svelte',
];

for (const page of pages) {
  const content = read(page);
  const name = path.basename(page, '.svelte');

  check(/LoadError/.test(content), `${name} does not import LoadError`);
  check(/Status\s*=\s*\$state<number/.test(content), `${name} does not declare error status state`);
  check(/e\.status\s*\?\s*\?\s*null/.test(content), `${name} does not capture error status from caught errors`);
  check(/<LoadError\s+status=/.test(content), `${name} does not render LoadError component`);
}

if (failures.length > 0) {
  console.error('\nFAILURES:');
  for (const f of failures) {
    console.error(`  - ${f}`);
  }
  console.error(`\n${failures.length} check(s) failed.`);
  throw new Error('Test failed');
}

console.log(`All ${pages.length} protection pages use the shared LoadError component.`);
console.log('test-load-errors-ui: PASS');
