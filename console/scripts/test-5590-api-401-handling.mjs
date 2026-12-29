// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: a 401 response from the server must surface as an error
// that carries the HTTP status, so code built on console/src/lib/api.ts can
// detect an unauthenticated response. Fails if the status handling is
// removed from api.ts.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const api = fs.readFileSync(path.join(root, 'src/lib/api.ts'), 'utf8');

// A failed response reports the status in its message, so a 401 appears as
// "Request failed (401)" rather than a generic failure.
assert.match(api, /let msg = `Request failed \(\$\{response\.status\}\)`;/, 'status message missing from api.ts');

// The thrown error carries the response status so callers can detect a 401
// through err.status.
assert.match(api, /const err = new Error\(msg\);/, 'error construction missing from api.ts');
assert.match(api, /\(err as Error & \{ status\?: number \}\)\.status = response\.status;/, 'status attachment missing from api.ts');

// Both requestJSON and requestBlob attach the status, so every API call
// handles a 401 the same way.
const statusAttaches = api.split('status = response.status;').length - 1;
assert.equal(statusAttaches, 2, 'requestJSON and requestBlob must both attach the status');

console.log('test-5590-api-401-handling: PASS');
