// SPDX-License-Identifier: AGPL-3.0-only
// Tests for console/src/lib/vault/totp.ts: RFC 6238 TOTP with HMAC-SHA1, 6
// digits, 30 second step and base32 secret decoding. Uses the RFC 6238 SHA1
// test vectors. Fails if the module is removed.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const totpTsPath = path.resolve(__dirname, '../src/lib/vault/totp.ts');
const source = fs.readFileSync(totpTsPath, 'utf8');
const transpiled = ts.transpileModule(source, {
  compilerOptions: {
    module: ts.ModuleKind.CommonJS,
    target: ts.ScriptTarget.ES2022,
  },
}).outputText;

const mod = { exports: {} };
new Function('exports', 'module', transpiled)(mod.exports, mod);
const {
  decodeBase32Secret,
  generateTotp,
  verifyTotp,
} = mod.exports;

// RFC 6238 Appendix B test vectors: the base32 form of the ASCII secret 1234567890 repeated, HMAC-SHA1, 30 second step, 6 digits.
const secret = ('GEZDGNBV' + 'GY3TQOJQ').repeat(2);
const vectors = [
  { at: 59, code: '287082' },
  { at: 1111111109, code: '081804' },
  { at: 1111111111, code: '050471' },
  { at: 1234567890, code: '005924' },
  { at: 2000000000, code: '279037' },
  { at: 20000000000, code: '353130' },
];

for (const { at, code } of vectors) {
  const result = await generateTotp(secret, at);
  assert.equal(result.code, code, `RFC 6238 vector at ${at}`);
  assert.ok(
    result.remainingSeconds >= 1 && result.remainingSeconds <= 30,
    'remaining seconds is within the current step',
  );
}

// Decoding produces the expected key bytes (20 bytes for the 160 bit secret).
const key = decodeBase32Secret(secret);
assert.equal(key.length, 20, 'base32 secret decodes to 20 bytes');

// Lower case and padding are accepted.
assert.equal(
  decodeBase32Secret(secret.toLowerCase()).length,
  20,
  'lower case base32 decodes',
);
assert.equal(
  decodeBase32Secret(secret + '=====').length,
  20,
  'padding is accepted',
);

// Invalid input is rejected with a clear error.
assert.throws(() => decodeBase32Secret('NOT!BASE32'), /base32/);
assert.throws(() => decodeBase32Secret(''), /empty/);

// Codes are always six digits, including leading zeros.
assert.equal(vectors[1].code.length, 6, 'leading zero code stays six digits');

// verifyTotp accepts the current step code and rejects a wrong code.
assert.equal(await verifyTotp(secret, '000000'), false, 'wrong code is rejected');
const nowCode = (await generateTotp(secret)).code;
assert.equal(await verifyTotp(secret, nowCode), true, 'current code verifies');

// Tolerance covers adjacent steps for client clock skew.
const now = Math.floor(Date.now() / 1000);
const previousCode = (await generateTotp(secret, now - 30)).code;
assert.equal(await verifyTotp(secret, previousCode), true, 'previous step code verifies');
const nextCode = (await generateTotp(secret, now + 30)).code;
assert.equal(await verifyTotp(secret, nextCode), true, 'next step code verifies');

// toleranceSteps of 0 accepts only the exact step.
assert.equal(await verifyTotp(secret, previousCode, { toleranceSteps: 0 }), false, 'zero tolerance rejects previous step');
assert.equal(await verifyTotp(secret, nowCode, { toleranceSteps: 0 }), true, 'zero tolerance accepts current step');

console.log('test-vault-totp: PASS');
