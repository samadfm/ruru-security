// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: Client Features tab shows LoadError with Retry on load failure
// and an EmptyState when no features are offered.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const comp = fs.readFileSync(path.join(root, 'src/components/client/ClientFeaturesSettings.svelte'), 'utf8');

assert.match(comp, /LoadError/, 'Features tab missing LoadError import');
assert.match(comp, /errorStatus\s*=\s*\$state<number\s*\|\s*null>/, 'Features tab missing error status state');
assert.match(comp, /e\.status\s*\?\s*\?\s*null/, 'Features tab missing error status capture from caught error');
assert.match(comp, /<LoadError\s+status=/, 'Features tab missing LoadError render with status prop');
assert.match(comp, /EmptyState/, 'Features tab missing EmptyState import');
assert.match(comp, /<EmptyState\s+title=/, 'Features tab missing EmptyState render');

console.log('test-6622-features-tab-error: PASS');
