// SPDX-License-Identifier: AGPL-3.0-only
// Tests for console/src/lib/vault/vault-json-export.ts: exportVaultJson produces the
// unencrypted vault JSON import format. Fails if the module is removed or
// its output shape changes.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VaultJsonTsPath = path.resolve(__dirname, '../src/lib/vault/vault-json-export.ts');
const VaultJsonSource = fs.readFileSync(VaultJsonTsPath, 'utf8');
const transpiled = ts.transpileModule(VaultJsonSource, {
  compilerOptions: {
    module: ts.ModuleKind.CommonJS,
    target: ts.ScriptTarget.ES2022,
  },
}).outputText;

const mod = { exports: {} };
new Function('exports', 'module', transpiled)(mod.exports, mod);
const { exportVaultJson } = mod.exports;

const items = [
  {
    name: 'Example login',
    notes: 'Work account',
    folder: 'Work',
    login: {
      username: 'alice@example.com',
      password: 's3cret',
      totp: 'JBSWY3DPEHPK3PXP',
      uris: [{ uri: 'https://example.com/login' }],
    },
  },
  {
    name: 'Personal login',
    notes: '',
    folder: 'Work',
    login: {
      username: 'bob@example.com',
      password: 'pass',
      totp: '',
      uris: [],
    },
  },
];

const json = exportVaultJson(items);

// Top level shape: unencrypted export with folders and items arrays.
assert.equal(json.encrypted, false, 'unencrypted export');
assert.equal(json.folders.length, 1, 'one folder for two items sharing a folder');
assert.equal(json.folders[0].name, 'Work', 'folder name preserved');
assert.equal(json.items.length, 2, 'two items exported');

// Item 0: type 1 login with all fields.
const first = json.items[0];
assert.equal(first.type, 1, 'login item type is 1');
assert.equal(first.name, 'Example login', 'item name');
assert.equal(first.notes, 'Work account', 'item notes');
assert.equal(first.folderId, json.folders[0].id, 'item links to its folder');
assert.equal(first.login.username, 'alice@example.com', 'login username');
assert.equal(first.login.password, 's3cret', 'login password');
assert.equal(first.login.totp, 'JBSWY3DPEHPK3PXP', 'login totp');
assert.deepEqual(first.login.uris, [{ uri: 'https://example.com/login' }], 'login uris');

// Item 1: missing optional fields default to empty strings, folder id set for repeat folder.
const second = json.items[1];
assert.equal(second.name, 'Personal login', 'second item name');
assert.equal(second.notes, '', 'missing notes defaults to empty string');
assert.equal(second.login.username, 'bob@example.com', 'second username');
assert.equal(second.login.password, 'pass', 'second password');
assert.equal(second.login.totp, '', 'missing totp defaults to empty string');
assert.deepEqual(second.login.uris, [], 'missing uris defaults to empty array');
assert.equal(Object.prototype.hasOwnProperty.call(second, 'folderId'), true, 'folderId present for repeat folder');

// Empty input produces empty folders and items.
const empty = exportVaultJson([]);
assert.equal(empty.encrypted, false, 'empty export is unencrypted');
assert.deepEqual(empty.folders, [], 'empty export has no folders');
assert.deepEqual(empty.items, [], 'empty export has no items');

console.log('test-vault-json-export: PASS');
