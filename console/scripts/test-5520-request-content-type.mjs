// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: console/src/lib/api.ts must send a JSON content type for every
// request body so the server can parse POST/PUT/PATCH payloads. Fails if the
// Content-Type header line is removed from api.ts.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const api = fs.readFileSync(path.join(root, 'src/lib/api.ts'), 'utf8');

const contentTypeSets = api.split("headers['Content-Type'] = 'application/json';").length - 1;
assert.equal(contentTypeSets, 2, 'requestJSON and requestBlob must both set Content-Type to application/json');

console.log('test-5520-api-json-header: PASS');
