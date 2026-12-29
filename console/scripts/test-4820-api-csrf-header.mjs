// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the API client sends the CSRF header on POST, PUT and DELETE
// requests. Fails if the header name or the method condition is removed from
// console/src/lib/api.ts.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const api = fs.readFileSync(path.join(root, 'src/lib/api.ts'), 'utf8');

assert.match(api, /'X-Ruru-CSRF'/, 'CSRF header name missing from api.ts');
assert.match(api, /method !== 'GET' && method !== 'HEAD'/, 'CSRF header method guard missing from api.ts');
assert.match(api, /'POST'/, 'POST method missing from api.ts');
assert.match(api, /'PUT'/, 'PUT method missing from api.ts');
assert.match(api, /'DELETE'/, 'DELETE method missing from api.ts');

console.log('test-4820-api-csrf-header: PASS');
