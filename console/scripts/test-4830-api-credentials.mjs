// SPDX-License-Identifier: AGPL-3.0-only
// Contract check: every request the console sends to the Ruru server must use
// same-origin credentials, so session cookies and the CSRF token are only ever
// sent to the same origin. Fails if requestJSON or requestBlob stop passing
// credentials: 'same-origin' to fetch.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function read(relPath) {
  return fs.readFileSync(path.join(root, relPath), 'utf8');
}

const api = read('src/lib/api.ts');

// Both request helpers in api.ts issue fetch calls to the server.
const fetchCalls = api.match(/const response = await fetch\(path, \{/g);
assert.strictEqual(fetchCalls?.length, 2, 'api.ts must have exactly two fetch call sites');

// Every fetch call must send same-origin credentials so the browser attaches
// the session cookie and sends the CSRF token only to the same origin.
assert.match(api, /credentials: 'same-origin'/, 'fetch call missing same-origin credentials');
assert.strictEqual((api.match(/credentials: 'same-origin'/g) ?? []).length, 2, 'both fetch calls must use same-origin credentials');

console.log('test-4830-api-credentials: PASS');
