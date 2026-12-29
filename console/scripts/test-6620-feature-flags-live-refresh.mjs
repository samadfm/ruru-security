// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: after the Owner turns a feature flag on in Settings, the
// sidebar must pick it up at once. Settings reports the saved flags to App,
// and App stores them, so Vault and other preview pages open without a reload.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const settings = fs.readFileSync(path.join(root, 'src', 'pages', 'SettingsPage.svelte'), 'utf8');
const app = fs.readFileSync(path.join(root, 'src', 'App.svelte'), 'utf8');

assert.ok(settings.includes('onFeatureFlagsChanged?: (flags: ApiFeatureFlags) => void;'), 'SettingsPage must accept onFeatureFlagsChanged');
assert.ok(/setFeatureFlag\(meta\.key, enabled, stepup\);\s*onFeatureFlagsChanged\?\.\(updated\);/.test(settings), 'SettingsPage must report saved flags to App right after saving');
assert.ok(/<SettingsPage[^>]*onFeatureFlagsChanged=\{\(flags\) => \{ featureFlags = flags; \}\}/.test(app), 'App must store flags reported by Settings');

console.log('test-6620-feature-flags-live-refresh: PASS');