// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the shared empty state component source exists.
// Fails if console/src/lib/ui/EmptyState.svelte is removed or its
// glass-empty markup is removed from it.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const component = fs.readFileSync(path.join(root, 'src/lib/ui/EmptyState.svelte'), 'utf8');

assert.match(component, /glass-empty/, 'EmptyState component root class missing from EmptyState.svelte');
assert.match(component, /glass-empty__title/, 'EmptyState title element missing from EmptyState.svelte');
assert.match(component, /glass-empty__detail/, 'EmptyState detail element missing from EmptyState.svelte');
assert.match(component, /glass-empty__action/, 'EmptyState action element missing from EmptyState.svelte');

console.log('test-5210-empty-state-component: PASS');
