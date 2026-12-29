// SPDX-License-Identifier: AGPL-3.0-only
// Tests for console/src/lib/vault/generator.ts: generatePassword (length 8 to
// 128, character classes, exclude ambiguous) and generatePassphrase (joins
// words). Character selection uses crypto.getRandomValues with rejection
// sampling so there is no modulo bias. Fails if the module is removed.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const generatorTsPath = path.resolve(__dirname, '../src/lib/vault/generator.ts');
const source = fs.readFileSync(generatorTsPath, 'utf8');
const transpiled = ts.transpileModule(source, {
  compilerOptions: {
    module: ts.ModuleKind.CommonJS,
    target: ts.ScriptTarget.ES2022,
  },
}).outputText;

const mod = { exports: {} };
new Function('exports', 'module', transpiled)(mod.exports, mod);
const { generatePassword, generatePassphrase } = mod.exports;

// Default length is 16.
const def = generatePassword();
assert.equal(def.length, 16, 'default password length is 16');

// Length limits: 8 and 128 are accepted, 7 and 129 are rejected.
assert.equal(generatePassword({ length: 8 }).length, 8, 'minimum length 8 is accepted');
assert.equal(generatePassword({ length: 128 }).length, 128, 'maximum length 128 is accepted');
assert.throws(() => generatePassword({ length: 7 }), /between 8 and 128/, 'length 7 is rejected');
assert.throws(() => generatePassword({ length: 129 }), /between 8 and 128/, 'length 129 is rejected');
assert.throws(() => generatePassword({ length: 8.5 }), /integer/, 'non-integer length is rejected');

// Single classes produce only characters from that class.
const lower = generatePassword({ length: 100, lowercase: true, uppercase: false, digits: false, symbols: false });
assert.ok(/^[a-z]+$/.test(lower), 'lowercase only contains lowercase letters');

const upper = generatePassword({ length: 100, lowercase: false, uppercase: true, digits: false, symbols: false });
assert.ok(/^[A-Z]+$/.test(upper), 'uppercase only contains uppercase letters');

const digit = generatePassword({ length: 100, lowercase: false, uppercase: false, digits: true, symbols: false });
assert.ok(/^[0-9]+$/.test(digit), 'digits only contains digits');

const symbol = generatePassword({ length: 100, lowercase: false, uppercase: false, digits: false, symbols: true });
assert.ok(/^[!@#$%^&*()\-_=+[\]{}|;:,.<>?/]+$/.test(symbol), 'symbols only contains symbols');

// All classes on covers all four classes in a long password.
const all = generatePassword({ length: 100 });
assert.ok(/[a-z]/.test(all), 'all classes includes lowercase');
assert.ok(/[A-Z]/.test(all), 'all classes includes uppercase');
assert.ok(/[0-9]/.test(all), 'all classes includes digits');
assert.ok(/[!@#$%^&*()\-_=+[\]{}|;:,.<>?/]/.test(all), 'all classes includes symbols');

// No class enabled is rejected.
assert.throws(() => generatePassword({
  length: 16, lowercase: false, uppercase: false, digits: false, symbols: false,
}), /At least one character class/, 'no classes is rejected');

// excludeAmbiguous removes ambiguous characters from the output.
const unambiguous = generatePassword({
  length: 128, lowercase: true, uppercase: true, digits: true, symbols: true, excludeAmbiguous: true,
});
for (const char of '0Oo1lI') {
  assert.ok(!unambiguous.includes(char), `excludeAmbiguous removes ${char}`);
}

// generatePassphrase joins words with the separator.
assert.equal(generatePassphrase(['apple', 'banana', 'cherry']), 'apple-banana-cherry', 'default separator is dash');
assert.equal(generatePassphrase(['one', 'two'], ' '), 'one two', 'custom separator');
assert.equal(generatePassphrase(['solo']), 'solo', 'single word');
assert.throws(() => generatePassphrase([]), /at least one word/, 'empty word list is rejected');
assert.throws(() => generatePassphrase(['ok', '']), /must not be empty/, 'empty word is rejected');

// No modulo bias: with all classes enabled the alphabet has 89 characters,
// and 256 % 89 = 78, so without rejection sampling roughly 88% of characters
// would be drawn 3/256 of the time and 12% only 2/256 — a 1.5x ratio.
// With rejection sampling every character is equally likely, so max/min
// frequency stays well below 1.3 over a large sample.
const samples = 10000;
const length = 100;
const counts = {};
for (let i = 0; i < samples; i++) {
  const pw = generatePassword({ length });
  for (const ch of pw) {
    counts[ch] = (counts[ch] ?? 0) + 1;
  }
}
const observed = Object.values(counts);
assert.equal(observed.length, 26 + 26 + 10 + 27, 'every alphabet character appears');
const min = Math.min(...observed);
const max = Math.max(...observed);
assert.ok(max / min < 1.3, `no modulo bias: max/min frequency ${(max / min).toFixed(2)} is below 1.3`);

console.log('test-vault-generator: PASS');
