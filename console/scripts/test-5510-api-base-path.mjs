// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: every request built by console/src/lib/api.ts must target the
// /api/v1 path. The apiGet, apiPost, apiPut and apiPatch helpers reject any path
// that is not a relative /api/v1/ path before they ever reach fetch. This test
// fails if the /api/v1 base path or its enforcement is removed from api.ts.
import assert from 'node:assert/strict';
import { apiGet, apiPost, apiPut, apiPatch } from '../src/lib/api.ts';

const outsideApiV1 = [
  ['apiGet', () => apiGet('/api/v2/health')],
  ['apiPost', () => apiPost('/api/v2/health', {})],
  ['apiPut', () => apiPut('/api/v2/health', {})],
  ['apiPatch', () => apiPatch('/api/v2/health', {})],
];

for (const [name, call] of outsideApiV1) {
  await assert.rejects(
    call,
    /Only relative \/api\/v1\/ paths are allowed/,
    `${name} rejects a path outside /api/v1/`
  );
}

await assert.rejects(
  () => apiGet('/api/v1/https://evil.com/health'),
  /Absolute URLs are not allowed/,
  'apiGet rejects an absolute URL hidden under /api/v1/'
);

console.log('test-5510-api-base-path: PASS');
