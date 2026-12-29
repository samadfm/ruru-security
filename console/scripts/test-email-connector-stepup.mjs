// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const apiSrc = fs.readFileSync(path.join(root, 'src/lib/api.ts'), 'utf8');

// The server binds the passkey step up to tenant_id, not client_id.
for (const action of ['create', 'update', 'delete', 'test']) {
  const at = apiSrc.indexOf(`performPasskeyStepUp('email.connector.${action}'`);
  assert.ok(at > 0, `${action} step up call exists`);
  const block = apiSrc.slice(at, at + 260);
  assert.match(block, /tenant_id: clientId\.trim\(\)/, `${action} sends tenant_id`);
  assert.ok(!/client_id:/.test(block), `${action} must not send client_id`);
}

// The update step up carries the saved connector type and secret state, which the server compares.
const upd = apiSrc.indexOf("performPasskeyStepUp('email.connector.update'");
assert.match(apiSrc.slice(upd, upd + 320), /connector_type: existing\.connector_type/);
assert.match(apiSrc.slice(upd, upd + 320), /has_secret: existing\.has_secret/);

console.log('Email connector step up checks passed.');