// SPDX-License-Identifier: AGPL-3.0-only
// TOTP (RFC 6238): time based one time codes with HMAC-SHA1 through WebCrypto,
// a 30 second step, 6 digit output and base32 (RFC 4648) secret decoding. Used
// to verify authenticator app codes. The secret bytes stay in this module and
// entered codes are compared in constant time so a valid code cannot be exposed
// by timing.

const stepSeconds = 30;
const digits = 6;
const modulus = 10 ** digits;
const macSize = 20; // HMAC-SHA1 output size in bytes

// RFC 4648 base32 alphabet.
const base32Alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export interface VerifyTotpOptions {
  readonly atSeconds?: number;
  readonly toleranceSteps?: number;
}

// Decodes a base32 shared secret into raw key bytes. Padding is optional and
// lower case is accepted. Throws on characters outside the base32 alphabet so
// the caller can show a clear error instead of computing a wrong code.
export function decodeBase32Secret(secret: string): Uint8Array {
  const cleaned = secret.trim().replace(/=+$/, '').toUpperCase();
  if (cleaned.length === 0) {
    throw new Error('Invalid base32 secret: secret is empty');
  }
  let buffer = 0;
  let bits = 0;
  const bytes: number[] = [];
  for (const char of cleaned) {
    const value = base32Alphabet.indexOf(char);
    if (value === -1) {
      throw new Error('Invalid base32 secret: only A-Z and 2-7 are allowed');
    }
    buffer = (buffer << 5) | value;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >> bits) & 0xff);
    }
  }
  return new Uint8Array(bytes);
}

function counterBytesFor(counter: number): ArrayBuffer {
  const bytes = new ArrayBuffer(8);
  const view = new DataView(bytes);
  // Bitwise shifts in JavaScript work on 32 bit integers, so shifting by 32 or
  // more bits silently wraps the shift count. Build the big endian counter with
  // division instead so all 8 bytes are correct for any counter value.
  let remaining = counter;
  for (let i = 7; i >= 0; i--) {
    view.setUint8(i, remaining % 256);
    remaining = Math.floor(remaining / 256);
  }
  return bytes;
}

function codeFromMac(mac: ArrayBuffer): string {
  const view = new DataView(mac);
  const offset = view.getUint8(macSize - 1) & 0x0f;
  const binary =
    ((view.getUint8(offset) & 0x7f) << 24) |
    ((view.getUint8(offset + 1) & 0xff) << 16) |
    ((view.getUint8(offset + 2) & 0xff) << 8) |
    (view.getUint8(offset + 3) & 0xff);
  return (binary % modulus).toString().padStart(digits, '0');
}

function constantTimeCompare(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let difference = 0;
  for (let i = 0; i < a.length; i++) {
    difference |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return difference === 0;
}

async function hmacSha1(key: CryptoKey, counter: number): Promise<ArrayBuffer> {
  return crypto.subtle.sign('HMAC', key, counterBytesFor(counter));
}

// Returns the 6 digit code for the given unix time (defaults to now) and the
// seconds left in the current 30 second step. atSeconds exists so tests and
// callers can pin a time instead of relying on the system clock.
export async function generateTotp(
  secret: string,
  atSeconds?: number,
): Promise<{ readonly code: string; readonly remainingSeconds: number }> {
  const keyBytes = decodeBase32Secret(secret);
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes as BufferSource,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign'],
  );
  const now = atSeconds ?? Math.floor(Date.now() / 1000);
  const counter = Math.floor(now / stepSeconds);
  const mac = await hmacSha1(key, counter);
  const code = codeFromMac(mac);
  const remainingSeconds = stepSeconds - (now % stepSeconds);
  return { code, remainingSeconds };
}

// Verifies an entered 6 digit code. By default it accepts the current step and
// one step either side, which covers client clock skew while keeping each code
// one time. Set toleranceSteps to 0 to accept only the exact current step.
export async function verifyTotp(
  secret: string,
  code: string,
  options: VerifyTotpOptions = {},
): Promise<boolean> {
  const tolerance = options.toleranceSteps ?? 1;
  const now = options.atSeconds ?? Math.floor(Date.now() / 1000);
  const currentStep = Math.floor(now / stepSeconds);
  const keyBytes = decodeBase32Secret(secret);
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes as BufferSource,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign'],
  );
  for (let offset = -tolerance; offset <= tolerance; offset++) {
    const mac = await hmacSha1(key, currentStep + offset);
    if (constantTimeCompare(code, codeFromMac(mac))) {
      return true;
    }
  }
  return false;
}
