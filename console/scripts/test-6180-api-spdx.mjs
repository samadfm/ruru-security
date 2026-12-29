// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: console/src/lib/api.ts must start with the SPDX licence
// comment so the API client carries the same licence statement as every
// other console entry point.
// Fails if the SPDX comment is removed from the first line of api.ts.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const api = fs.readFileSync(path.join(root, 'src/lib/api.ts'), 'utf8');

const firstLine = api.split('\n')[0];
const spdx = '// SPDX-License-Identifier: AGPL-3.0-only';

assert.strictEqual(
  firstLine,
  spdx,
  `console/src/lib/api.ts must start with the SPDX licence comment as its first line, but found: ${firstLine}`,
);

console.log('test-6180-api-spdx: PASS - api.ts starts with the SPDX licence comment');
