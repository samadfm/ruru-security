// SPDX-License-Identifier: AGPL-3.0-only
// Tests for console/src/lib/vault/health.ts: passwordStrength, findReused, isOld.
// Covers weak, reused, strong and old samples. Fails if the module is removed.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const healthTsPath = path.resolve(__dirname, '../src/lib/vault/health.ts');
const healthSource = fs.readFileSync(healthTsPath, 'utf8');
const transpiled = ts.transpileModule(healthSource, {
  compilerOptions: {
    module: ts.ModuleKind.CommonJS,
    target: ts.ScriptTarget.ES2022,
  },
}).outputText;

const mod = { exports: {} };
new Function('exports', 'module', transpiled)(mod.exports, mod);
const { passwordStrength, findReused, isOld } = mod.exports;

// passwordStrength: 0 to 4 from length and character classes.
assert.equal(passwordStrength(''), 0, 'empty password is strength 0');
assert.equal(passwordStrength('abc'), 1, 'short lowercase password scores 1 for one class');
assert.equal(passwordStrength('password'), 2, 'lowercase only length 8 scores 2');
assert.equal(passwordStrength('Password'), 3, 'adds uppercase for score 3');
assert.equal(passwordStrength('Password1'), 4, 'adds digit for score 4');
assert.equal(passwordStrength('Pass1!'), 4, 'four classes caps at 4');
assert.equal(passwordStrength('longpassword123!'), 4, 'long mixed password scores 4');
assert.equal(passwordStrength(passwordStrength), 0, 'non-string input scores 0');

// findReused: groups of item ids sharing a password.
const items = [
  { id: 'item-1', password: 'pw-a' },
  { id: 'item-2', password: 'pw-b' },
  { id: 'item-3', password: 'pw-a' },
  { id: 'item-4', password: 'pw-b' },
  { id: 'item-5', password: 'unique' },
];
const reused = findReused(items);
assert.deepEqual(reused, [['item-1', 'item-3'], ['item-2', 'item-4']], 'two reused password groups');
assert.equal(findReused([]).length, 0, 'empty list has no reused groups');
assert.equal(findReused([{ id: 'x', password: 'only' }]).length, 0, 'unique password is not reused');
const before = JSON.stringify(items);
findReused(items);
assert.equal(JSON.stringify(items), before, 'findReused does not mutate its input');

// isOld: age relative to now.
assert.equal(isOld({ id: 'old', password: 'pw', updatedAt: '2020-01-01T00:00:00Z' }, 365), true, '2020 item is old');
assert.equal(isOld({ id: 'new', password: 'pw', updatedAt: new Date().toISOString() }, 365), false, 'recent item is not old');
assert.equal(isOld({ id: 'no-date', password: 'pw' }, 365), false, 'missing date is not old');
assert.equal(isOld({ id: 'bad-date', password: 'pw', updatedAt: 'not-a-date' }, 365), false, 'unparseable date is not old');

console.log('test-vault-health: PASS');
