// SPDX-License-Identifier: AGPL-3.0-only
// Each RMM tab must show only the results of its own actions.
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';

const page = readFileSync(new URL('../src/pages/DeviceDetailPage.svelte', import.meta.url), 'utf8');
const api = readFileSync(new URL('../src/lib/api.ts', import.meta.url), 'utf8');

assert.match(api, /action\?: string;\n\s+reported_at: string;/, 'ApiRMMCommandResult must carry action');
assert.ok(!/\{#each rmmResults\.slice/.test(page), 'no tab may list every RMM result');
assert.ok(page.includes("resultsFor(['process.list', 'process.kill'])"), 'processes tab filter');
assert.ok(page.includes("resultsFor(['service.list', 'service.restart'])"), 'services tab filter');
assert.ok(page.includes("resultsFor(['eventlog.read'])"), 'event log tab filter');
assert.ok(page.includes("resultsFor(['file.browse'])"), 'files tab filter');
console.log('rmm results per tab ok');