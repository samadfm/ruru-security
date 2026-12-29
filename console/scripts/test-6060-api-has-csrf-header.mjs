// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: console/src/lib/api.ts must set the CSRF header name on every
// mutating request so the server rejects forged requests. Fails if the
// X-Ruru-CSRF header line is removed from api.ts.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const api = fs.readFileSync(path.join(root, 'src/lib/api.ts'), 'utf8');

const csrfHeaderSets = api.split("headers['X-Ruru-CSRF'] = csrfToken;").length - 1;
assert.equal(
  csrfHeaderSets,
  2,
  'requestJSON and requestBlob must both set the X-Ruru-CSRF CSRF header',
);

console.log('test-6060-api-has-csrf-header: PASS');
