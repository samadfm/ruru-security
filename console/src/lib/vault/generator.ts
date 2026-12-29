// SPDX-License-Identifier: AGPL-3.0-only
// Password and passphrase generator for the vault. Character selection uses
// crypto.getRandomValues with rejection sampling so every character in the
// alphabet is equally likely and there is no modulo bias. Ambiguous
// characters (0 O o 1 l I) can be excluded so generated passwords are easy
// to read and type.

export interface GeneratePasswordOptions {
  readonly length?: number;
  readonly lowercase?: boolean;
  readonly uppercase?: boolean;
  readonly digits?: boolean;
  readonly symbols?: boolean;
  readonly excludeAmbiguous?: boolean;
}

const defaultLength = 16;
const minLength = 8;
const maxLength = 128;

const lowercase = 'abcdefghijklmnopqrstuvwxyz';
const uppercase = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const digits = '0123456789';
const symbols = '!@#$%^&*()-_=+[]{}|;:,.<>?/';

// Characters that look alike and are excluded when excludeAmbiguous is set.
const ambiguous = '0Oo1lI';

// Builds the alphabet from the selected classes, with ambiguous characters
// removed when requested. Returns an empty string when no class is enabled.
function alphabetFor(opts: GeneratePasswordOptions): string {
  let alphabet = '';
  if (opts.lowercase !== false) alphabet += lowercase;
  if (opts.uppercase !== false) alphabet += uppercase;
  if (opts.digits !== false) alphabet += digits;
  if (opts.symbols !== false) alphabet += symbols;
  if (opts.excludeAmbiguous) {
    alphabet = alphabet.split('').filter((char) => !ambiguous.includes(char)).join('');
  }
  return alphabet;
}

// Picks a uniform random index into an n-character alphabet. Rejection
// sampling: bytes in the top partial bucket of 256 % n values are redrawn,
// so every index 0..n-1 has exactly floor(256 / n) representations and no
// modulo bias.
function randomIndex(n: number): number {
  const limit = 256 - (256 % n);
  const bytes = new Uint8Array(1);
  for (;;) {
    crypto.getRandomValues(bytes);
    const byte = bytes[0]!;
    if (byte < limit) {
      return byte % n;
    }
  }
}

// Generates a random password of length 8 to 128 from the enabled character
// classes. At least one class must be enabled. Throws on invalid length or
// empty alphabet so the caller can show a clear error.
export function generatePassword(opts: GeneratePasswordOptions = {}): string {
  const length = opts.length ?? defaultLength;
  if (!Number.isInteger(length) || length < minLength || length > maxLength) {
    throw new Error('Password length must be an integer between 8 and 128');
  }
  const alphabet = alphabetFor(opts);
  if (alphabet.length === 0) {
    throw new Error('At least one character class must be enabled');
  }
  const chars: string[] = [];
  for (let i = 0; i < length; i++) {
    chars.push(alphabet[randomIndex(alphabet.length)]!);
  }
  return chars.join('');
}

// Joins words into a passphrase separated by separator (default '-'). At
// least one non-empty word is required.
export function generatePassphrase(words: readonly string[], separator = '-'): string {
  if (words.length === 0) {
    throw new Error('Passphrase needs at least one word');
  }
  for (const word of words) {
    if (word.trim().length === 0) {
      throw new Error('Passphrase words must not be empty');
    }
  }
  return words.join(separator);
}
