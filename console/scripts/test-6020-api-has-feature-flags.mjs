// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: console/src/lib/api.ts must keep defining getFeatureFlags
// so the settings page can read feature flags from the server.
// Fails if getFeatureFlags is removed from api.ts.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const api = fs.readFileSync(path.join(root, 'src/lib/api.ts'), 'utf8');

assert.match(api, /getFeatureFlags:/, 'api.ts no longer defines getFeatureFlags');

console.log('test-6020-api-has-feature-flags: PASS - api.ts defines getFeatureFlags');
