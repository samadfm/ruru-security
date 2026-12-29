// SPDX-License-Identifier: AGPL-3.0-only
// Tests for console/src/lib/vault/vault-json-import.ts: parseVaultJson
// accepts logins, secure notes and cards from an unencrypted vault JSON export
// and rejects invalid JSON, encrypted exports and files over 5 MiB with clear
// errors. Item values are never logged. Fails if the module is removed.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const importTsPath = path.resolve(__dirname, '../src/lib/vault/vault-json-import.ts');
const source = fs.readFileSync(importTsPath, 'utf8');
const transpiled = ts.transpileModule(source, {
  compilerOptions: {
    module: ts.ModuleKind.CommonJS,
    target: ts.ScriptTarget.ES2022,
  },
}).outputText;

const mod = { exports: {} };
new Function('exports', 'module', transpiled)(mod.exports, mod);
const { parseVaultJson, VaultJsonImportError } = mod.exports;

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function assertImportError(input, messagePart) {
  let caught = null;
  try {
    parseVaultJson(input);
  } catch (error) {
    caught = error;
  }
  assert.ok(caught, `expected an error containing "${messagePart}"`);
  assert.ok(caught instanceof VaultJsonImportError, 'expected a VaultJsonImportError');
  assert.match(String(caught.message), new RegExp(escapeRegExp(messagePart)), 'error message');
}

// A valid export with a login, a secure note and a card.
const exportJson = JSON.stringify({
  encrypted: false,
  folders: [{ id: 'folder-1', name: 'Work' }],
  items: [
    {
      type: 1,
      name: 'Example login',
      notes: 'Work account',
      folderId: 'folder-1',
      login: {
        username: 'alice@example.com',
        password: 's3cret',
        totp: 'JBSWY3DPEHPK3PXP',
        uris: [{ uri: 'https://example.com/login' }, { uri: 'https://example.com/' }],
      },
    },
    {
      type: 2,
      name: 'Secure note',
      secureNote: { type: 'text', textContent: 'Meeting notes' },
    },
    {
      type: 3,
      name: 'Credit card',
      card: {
        cardholderName: 'Alice Example',
        brand: 'Visa',
        number: '4111111111111111',
        expirationMonth: '12',
        expirationYear: '2030',
        code: '123',
      },
    },
    { type: 4, name: 'Identity' }, // not a login, note or card: skipped
  ],
});

const result = parseVaultJson(exportJson);

assert.equal(result.folders.length, 1, 'one folder');
assert.equal(result.folders[0].id, 'folder-1', 'folder id');
assert.equal(result.folders[0].name, 'Work', 'folder name');
assert.equal(result.items.length, 3, 'identity item is skipped');

const login = result.items[0];
assert.equal(login.type, 1, 'login type');
assert.equal(login.name, 'Example login', 'login name');
assert.equal(login.notes, 'Work account', 'login notes');
assert.equal(login.folder, 'folder-1', 'login folder');
assert.equal(login.login.username, 'alice@example.com', 'login username');
assert.equal(login.login.password, 's3cret', 'login password');
assert.equal(login.login.totp, 'JBSWY3DPEHPK3PXP', 'login totp');
assert.deepEqual(
  login.login.uris,
  [{ uri: 'https://example.com/login' }, { uri: 'https://example.com/' }],
  'login uris',
);

const note = result.items[1];
assert.equal(note.type, 2, 'secure note type');
assert.equal(note.name, 'Secure note', 'secure note name');
assert.equal(note.notes, '', 'missing notes defaults to empty string');
assert.equal(note.secureNote.noteType, 'text', 'secure note type field');
assert.equal(note.secureNote.textContent, 'Meeting notes', 'secure note text');

const card = result.items[2];
assert.equal(card.type, 3, 'card type');
assert.equal(card.name, 'Credit card', 'card name');
assert.equal(card.card.cardholderName, 'Alice Example', 'cardholder name');
assert.equal(card.card.brand, 'Visa', 'card brand');
assert.equal(card.card.number, '4111111111111111', 'card number');
assert.equal(card.card.expirationMonth, '12', 'card expiry month');
assert.equal(card.card.expirationYear, '2030', 'card expiry year');
assert.equal(card.card.code, '123', 'card code');

// Missing optional fields default to empty strings.
const minimal = parseVaultJson(
  JSON.stringify({ encrypted: false, items: [{ type: 1, name: 'Only name' }] }),
);
assert.equal(minimal.items[0].notes, '', 'missing notes defaults to empty string');
assert.equal(minimal.items[0].login.username, '', 'missing username defaults to empty string');
assert.equal(minimal.items[0].login.password, '', 'missing password defaults to empty string');
assert.deepEqual(minimal.items[0].login.uris, [], 'missing uris defaults to empty list');

// Missing secure note or card details default to empty fields.
const minimalNote = parseVaultJson(
  JSON.stringify({ encrypted: false, items: [{ type: 2, name: 'Note only' }] }),
);
assert.equal(minimalNote.items[0].secureNote.noteType, '', 'missing note type defaults to empty string');
assert.equal(minimalNote.items[0].secureNote.textContent, '', 'missing text content defaults to empty string');

const minimalCard = parseVaultJson(
  JSON.stringify({ encrypted: false, items: [{ type: 3, name: 'Card only' }] }),
);
assert.equal(minimalCard.items[0].card.cardholderName, '', 'missing card fields default to empty strings');
assert.equal(minimalCard.items[0].card.number, '', 'missing card number defaults to empty string');

// Empty export.
const empty = parseVaultJson(JSON.stringify({ encrypted: false, folders: [], items: [] }));
assert.deepEqual(empty.folders, [], 'empty export has no folders');
assert.deepEqual(empty.items, [], 'empty export has no items');

// Malformed JSON is rejected.
assertImportError('{not valid json', 'File is not valid JSON');
assertImportError('', 'File is not valid JSON');

// Non-object top levels are rejected.
assertImportError(JSON.stringify([1, 2, 3]), 'File is not a valid vault JSON export');
assertImportError(JSON.stringify('hello'), 'File is not a valid vault JSON export');
assertImportError(JSON.stringify(42), 'File is not a valid vault JSON export');

// Missing encrypted flag is rejected.
assertImportError(JSON.stringify({ folders: [], items: [] }), 'File is not a valid unencrypted vault JSON export');

// Encrypted exports are rejected.
assertImportError(
  JSON.stringify({ encrypted: true, folders: [], items: [] }),
  'Encrypted exports are not supported',
);

// Files over 5 MiB are rejected before parsing.
const big = JSON.stringify({
  encrypted: false,
  folders: [],
  items: [],
  padding: 'x'.repeat(6 * 1024 * 1024),
});
assert.ok(big.length > 5 * 1024 * 1024, 'test fixture is over 5 MiB');
assertImportError(big, 'File is too large');
assertImportError(big, '5 MiB');

// Structural validation.
assertImportError(
  JSON.stringify({ encrypted: false, items: 'nope' }),
  'items must be a list',
);
assertImportError(
  JSON.stringify({ encrypted: false, folders: 'nope', items: [] }),
  'folders must be a list',
);
assertImportError(
  JSON.stringify({ encrypted: false, items: [{ type: 1 }] }),
  'Item name must be text',
);
assertImportError(
  JSON.stringify({ encrypted: false, items: ['not an object'] }),
  'Each item must be an object',
);
assertImportError(
  JSON.stringify({ encrypted: false, items: [{ type: 1, name: 'x', login: 'nope' }] }),
  'Login details must be an object',
);
assertImportError(
  JSON.stringify({ encrypted: false, items: [{ type: 1, name: 'x', login: { uris: 'nope' } }] }),
  'Login uris must be a list',
);
assertImportError(
  JSON.stringify({ encrypted: false, items: [{ type: 1, name: 'x', login: { uris: [{ uri: 7 }] } } ] }),
  'Uri must be text',
);
assertImportError(
  JSON.stringify({ encrypted: false, items: [{ type: 2, name: 'x', secureNote: 'nope' }] }),
  'Secure note details must be an object',
);
assertImportError(
  JSON.stringify({ encrypted: false, items: [{ type: 3, name: 'x', card: 'nope' }] }),
  'Card details must be an object',
);

// Field length limits.
const longName = 'a'.repeat(4097);
assertImportError(
  JSON.stringify({ encrypted: false, items: [{ type: 1, name: longName }] }),
  'Item name is too long',
);
const longNote = 'b'.repeat(4097);
assertImportError(
  JSON.stringify({ encrypted: false, items: [{ type: 2, name: 'x', notes: longNote }] }),
  'Item notes is too long',
);

console.log('test-vault-json-import: PASS');
