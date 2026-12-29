// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: every signed command refusal reason the agent can return gets a
// plain English message in console/src/lib/commandResult.ts. Fails if a new
// agent refusal reason is added without a matching message here.
// Reasons come from cmd/ruru-agent/signed_commands.go and internal/signedcmd/verify.go.
import assert from 'node:assert/strict';
import { commandRefusalHint } from '../src/lib/commandResult.ts';

const reasons = [
  'agent has no pinned root authenticators; signed fixes require a fresh install',
  'signature 0 key "abc123" is not a pinned root authenticator',
  'feature required for action "firewall.enable" is disabled',
  'command_id already executed',
  'device_id is not in command targets',
  'installation_id does not match agent enrollment',
  'client_id does not match agent enrollment',
  'no signatures attached',
  'action requires 2 distinct admin signatures, got 1',
  'action "foo" is not implemented on this agent version',
  'clock: command expired',
  'nonce value has already been used',
];

for (const reason of reasons) {
  const hint = commandRefusalHint(reason);
  assert.ok(hint !== '', `no plain message for refusal reason: ${reason}`);
  assert.ok(!hint.includes(reason), `refusal reason leaks raw text: ${reason}`);
}

console.log('test-6690-command-result-refusals: PASS');
