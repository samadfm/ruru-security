// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const apiSrc = fs.readFileSync(path.join(root, 'src/lib/api.ts'), 'utf8');
const modalSrc = fs.readFileSync(path.join(root, 'src/components/SignedCommandModal.svelte'), 'utf8');
const pageSrc = fs.readFileSync(path.join(root, 'src/pages/DeviceDetailPage.svelte'), 'utf8');

// The browser recomputes the challenge from the envelope before any passkey prompt.
const signAt = apiSrc.indexOf('signCommandWithPasskey: async');
const checkAt = apiSrc.indexOf('await assertChallengeMatchesEnvelope(envelope, challengeB64URL)', signAt);
const getAt = apiSrc.indexOf('navigator.credentials.get', signAt);
assert.ok(signAt > 0 && checkAt > signAt && checkAt < getAt, 'challenge check must come before the passkey prompt');
assert.match(apiSrc, /crypto\.subtle\.digest\('SHA-256'/);
assert.match(apiSrc, /delete e\.signatures/);

// A missing issue time is refused, not skipped.
assert.match(apiSrc, /has no issue time, so it will not be signed/);

// The modal checks freshness of a command it just created, and every signing call passes the envelope.
assert.match(modalSrc, /assertFreshEnvelope\(current\)/);
assert.match(modalSrc, /current\.command\.envelope/);
assert.match(pageSrc, /cmd\.challenge_b64url \?\? '', cmd\.envelope/);
assert.ok(!/signCommandWithPasskey\(\s*clientId,\s*created\.command\.command_id,\s*created\.challenge_b64url\s*\)/.test(apiSrc), 'every sign call must pass the envelope');

console.log('Signing challenge checks passed.');