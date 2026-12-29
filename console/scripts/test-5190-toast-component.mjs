// SPDX-License-Identifier: AGPL-3.0-only
// Contract check for the Toast component: source exists and renders a message prop.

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

// 1. Toast component file exists
const toastPath = path.join(uiDir, 'Toast.svelte');
check(fs.existsSync(toastPath), 'Missing console/src/lib/ui/Toast.svelte');

// 2. Toast is exported from the UI barrel
const indexContent = read('src/lib/ui/index.ts');
check(/export \{ default as Toast \} from '\.\/Toast\.svelte'/.test(indexContent),
  'Toast not exported from console/src/lib/ui/index.ts');

// 3. Toast component renders the message prop
const toastContent = read('src/lib/ui/Toast.svelte');
check(/toast\.message/.test(toastContent), 'Toast missing toast.message rendering');
check(/glass-toast__message/.test(toastContent), 'Toast missing message content element');

// 4. toastStore declares the message field
const storeContent = read('src/lib/ui/toastStore.svelte.ts');
check(/message:\s*string/.test(storeContent), 'toastStore missing message field');

if (failures.length > 0) {
  console.error('\nFAILURES:');
  for (const f of failures) {
    console.error(`  - ${f}`);
  }
  console.error(`\n${failures.length} check(s) failed.`);
  throw new Error('Test failed');
}

console.log('test-5190-toast-component: PASS');
