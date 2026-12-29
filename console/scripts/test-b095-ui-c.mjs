// SPDX-License-Identifier: AGPL-3.0-only
// Contract check for B-095 UI-C: Settings SSO provider blocks, Agent updates device status.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

const settingsPage = read('src/pages/SettingsPage.svelte');
const agentUpdatesSection = read('src/components/AgentUpdatesSection.svelte');

// 1. Settings SSO: each provider (Entra, Google, Okta, Generic) as own block/card
// The SsoProviderPicker is replaced with vertical stack of provider cards
assert.match(settingsPage, /MSP staff sign in/);
assert.match(settingsPage, /provider-card/); // new card class for each provider
// Provider labels come from SSO_PRESETS at runtime; check the import and iteration
assert.match(settingsPage, /SSO_PRESETS/);
assert.match(settingsPage, /\{#each SSO_PRESETS/);
assert.match(settingsPage, /preset\w*\.label/);

// Steps shown as numbered vertical list (ol > li) inside each provider card
assert.match(settingsPage, /<ol class="(glass-)?provider-steps">/);
assert.match(settingsPage, /<li>/);

// Input fields below the steps for the selected provider
assert.match(settingsPage, /oidcIssuer/);
assert.match(settingsPage, /oidcClientAppId/);
assert.match(settingsPage, /oidcClientSecret/);

// No horizontal scrolling at 1366px - CSS grid stacks vertically or uses 1fr
// Check that provider cards use flex column or grid with 1fr (in SettingsPage.svelte style block)
assert.match(settingsPage, /\.(glass-)?provider-card/);
assert.match(settingsPage, /flex-direction:\s*column/);
assert.match(settingsPage, /\.(glass-)?provider-grid/);
assert.match(settingsPage, /grid-template-columns:\s*1fr/);

// SSO sign in stays disabled with honest message
assert.match(settingsPage, /disabled in this build|not yet enabled|coming soon/i);

// 2. Agent updates: automatic updates by default
assert.match(agentUpdatesSection, /rolloutMode.*automatic/);

// Clear status per device: Up to date, Update pending, Unknown with Refresh action
assert.match(agentUpdatesSection, /Up to date/);
assert.match(agentUpdatesSection, /Update pending/);
assert.match(agentUpdatesSection, /Unknown/);
assert.match(agentUpdatesSection, /Refresh/);

// Windows and Mac devices use same states (no platform-specific logic in status display)
assert.doesNotMatch(agentUpdatesSection, /os_name.*Windows.*status|os_name.*Mac.*status/);

// Show real agent version, never 0.1.0-dev when real version reported
// The check for '0.1.0-dev' in script is a sentinel to detect unknown versions
assert.match(agentUpdatesSection, /agent_version/);
assert.match(agentUpdatesSection, /getAgentVersion/);
assert.match(agentUpdatesSection, /Unknown/); // displays Unknown for dev/empty versions

// Agent update status column in device table
assert.match(agentUpdatesSection, /Agent update status|Update status/);

console.log('test-b095-ui-c: PASS');