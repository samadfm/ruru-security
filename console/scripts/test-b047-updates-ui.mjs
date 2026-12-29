// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = path.dirname(fileURLToPath(import.meta.url));
const consoleRoot = path.resolve(dir, '..');

const settingsSrc = fs.readFileSync(path.join(consoleRoot, 'src', 'pages', 'SettingsPage.svelte'), 'utf8');
const updatesSrc = fs.readFileSync(path.join(consoleRoot, 'src', 'components', 'AgentUpdatesSection.svelte'), 'utf8');

assert.match(settingsSrc, /<AgentUpdatesSection/, 'SettingsPage must mount AgentUpdatesSection');
assert.match(updatesSrc, /Agent updates/, 'Heading must be Agent updates');
assert.match(updatesSrc, /uploadReleaseBundle/, 'Must upload signed release via uploadReleaseBundle');
assert.match(updatesSrc, /Automatic/, 'Must offer Automatic rollout mode');
assert.match(updatesSrc, /Pinned/, 'Must offer Pinned rollout mode');
assert.match(updatesSrc, /Paused/, 'Must offer Paused rollout mode');
assert.match(updatesSrc, /Agent version per device/, 'Must show agent version per device');
assert.match(updatesSrc, /Recent rollbacks/, 'Must show recent rollbacks with reason');
assert.match(updatesSrc, /<summary>Technical details<\/summary>/, 'Technical details must be collapsed');

// Extract template markup only (after </script>) and verify no jargon appears on screen.
const markup = updatesSrc.split('</script>')[1] || '';
assert.doesNotMatch(markup, /\bmanifest\b/i, 'Visible UI must not contain jargon word "manifest"');
assert.doesNotMatch(markup, /\bcounter\b/i, 'Visible UI must not contain jargon word "counter"');

console.log('PASS: B-047 Agent updates UI checks');
