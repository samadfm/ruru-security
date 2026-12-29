// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: a sidebar item behind a preview feature flag must explain itself
// and lead to Settings instead of being a dead disabled button.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = dirname(fileURLToPath(import.meta.url));
const app = readFileSync(join(dir, '..', 'src', 'App.svelte'), 'utf8');

assert.doesNotMatch(app, /disabled: !isFeatureEnabled\(item\.featureFlag\)/);
assert.match(app, /if \(!isFeatureEnabled\(item\.featureFlag\)\) \{/);
assert.match(app, /Feature flags/);
assert.match(app, /navigateTo\('settings', 'settings'\)/);
console.log('test-5890-feature-nav-hint: PASS');
