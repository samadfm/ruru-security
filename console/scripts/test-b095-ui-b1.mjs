// SPDX-License-Identifier: AGPL-3.0-only
// Contract check for B-095 UI-B1: Health page loading skeleton, Protection templates app control empty state.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

const healthPage = read('src/pages/HealthPage.svelte');
const protectionTemplatesPage = read('src/pages/ProtectionTemplatesPage.svelte');
const apiTs = read('src/lib/api.ts');

// 1. Health page: shows loading skeleton while loading
assert.match(healthPage, /\{#if loading\}/);
assert.match(healthPage, /Skeleton lines=\{3\} label="Loading health summary"/);
assert.match(healthPage, /Skeleton lines=\{5\} label="Loading health checks"/);

// 2. Health page: shows honest error state with Retry button
assert.match(healthPage, /\{:else if error\}/);
assert.match(healthPage, /EmptyState title="Could not load health"/);
assert.match(healthPage, /Try again/);
assert.match(healthPage, /onclick=\{\(\) => void load\(\)\}/);

// 3. Health page: reloads when selectedClientId changes (reactive)
assert.match(healthPage, /\$effect\(\(\) => \{/);
assert.match(healthPage, /selectedClientId/);
assert.match(healthPage, /void load\(\)/);

// 4. Protection templates page: has app-control tab in templateTabs
assert.match(protectionTemplatesPage, /\{ id: 'app-control', label: 'Application control' \}/);

// 5. Protection templates page: fetches app-control settings when opening editor
assert.match(protectionTemplatesPage, /getAppControlSettings/);

// 6. Protection templates page: shows honest empty state for app control when no settings
assert.match(protectionTemplatesPage, /Application control settings not configured for this template/);

// 7. API has getAppControlSettings function
assert.match(apiTs, /getAppControlSettings: \(templateId: string\) =>/);

console.log('test-b095-ui-b1: PASS');