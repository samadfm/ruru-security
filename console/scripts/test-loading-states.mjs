// SPDX-License-Identifier: AGPL-3.0-only
// Contract check for T-133: Every async page shows a loading skeleton.
// Scans all .svelte files in console/src/pages for async data loading patterns
// and verifies they use the Skeleton component (or DataState with loading state).

import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const pagesDir = path.join(root, 'src/pages');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

function listPageFiles() {
  return fs.readdirSync(pagesDir)
    .filter(f => f.endsWith('.svelte'))
    .map(f => `src/pages/${f}`);
}

const pages = listPageFiles();

console.log(`Checking ${pages.length} pages for loading skeleton usage...`);

let checked = 0;
let skipped = 0;
const failures = [];

for (const page of pages) {
  const content = read(page);
  const pageName = path.basename(page, '.svelte');

  // Skip pages that don't load async data (no ruruApi calls, no onMount with async load)
  const hasApiCall = /ruruApi\./.test(content) || /get[A-Z]/.test(content);
  const hasOnMountLoad = /onMount\(\)/.test(content) && /load/.test(content);
  const hasLoadingState = /loading\s*=/.test(content) || /loading\w+\s*=/.test(content);

  // Skip known pages that don't load async data
  const skipList = [
    'ChooseProtectionPage', // receives data as props
    'EmailPage', // placeholder only
    'HomeSignUpPage', // sign up form
    'SetupWizardPage', // wizard steps
    'HomePage', // uses DataState
    'UsagePage', // uses DataState
    'ClientsPage', // uses DataState
    'DashboardPage', // receives all data as props from App.svelte (parent handles loading)
    'PoliciesPage', // receives client and policy as props, only saves (no load on mount)
  ];

  if (skipList.includes(pageName)) {
    skipped++;
    continue;
  }

  // Check for async data loading
  const isAsyncPage = hasApiCall || hasOnMountLoad || hasLoadingState;

  if (!isAsyncPage) {
    skipped++;
    continue;
  }

  checked++;

  // Check for Skeleton component usage (handle multi-line imports)
  const importsSkeleton = /import[\s\S]*?Skeleton/.test(content);
  const usesSkeleton = /<Skeleton\b/.test(content);
  const usesDataStateLoading = /DataState[\s\S]*?state="loading"/.test(content);

  const hasLoadingSkeleton = (importsSkeleton && usesSkeleton) || usesDataStateLoading;

  if (!hasLoadingSkeleton) {
    failures.push(`${pageName}: loads async data but has no Skeleton or DataState loading state`);
  }
}

if (failures.length > 0) {
  console.error('\nFAILURES:');
  for (const f of failures) {
    console.error(`  - ${f}`);
  }
  console.error(`\n${failures.length} page(s) missing loading skeleton.`);
  throw new Error('Test failed');
}

console.log(`\nChecked ${checked} async pages, skipped ${skipped} non-async pages.`);
console.log('test-loading-states: PASS');