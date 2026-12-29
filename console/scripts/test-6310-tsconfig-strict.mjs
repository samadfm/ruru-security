// SPDX-License-Identifier: AGPL-3.0-only
// Contract test: the console TypeScript config must exist and keep strict
// type checking so the console build keeps its type safety guarantees.
// Fails if console/tsconfig.json is removed or strict mode is weakened.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const tsConfig = path.join(root, 'tsconfig.json');

assert.ok(
  fs.existsSync(tsConfig),
  'console/tsconfig.json must exist so the console type checks stay strict'
);

const content = fs.readFileSync(tsConfig, 'utf8');

assert.ok(
  content.includes('"strict": true'),
  'console/tsconfig.json must keep "strict": true'
);

console.log('console/tsconfig.json exists and keeps strict type checking.');
