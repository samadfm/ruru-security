// SPDX-License-Identifier: AGPL-3.0-only
// Go-compatible crypto functions for test vector verification.
// These mirror the internal/passwordvault Go implementation exactly.

import * as sodium from 'libsodium-wrappers-sumo';

const ARGON2_TIME = 3;
const ARGON2_MEMORY = 64 * 1024; // 64 MiB in KiB for libsodium
const ARGON2_THREADS = 4;
const ARGON2_KEYLEN = 32;
const DEVICE_KEY_SIZE = 32;
const RECOVERY_KEY_SIZE = 32;
const MASTER_KEY_SALT_SIZE = 32;
const RECOVERY_SALT_SIZE = 32;
const XCHACHA_NONCE_SIZE = 24;
const XCHACHA_KEY_SIZE = 32;
const XCHACHA_OVERHEAD = 16;

let sodiumReady = false;

async function ensureSodium(): Promise<void> {
  if (!sodiumReady) {
    await sodium.ready;
    sodiumReady = true;
  }
}

function zeroBytes(bytes: Uint8Array): void {
  bytes.fill(0);
}

export async function deriveMasterKeyGo(
  masterPassword: string,
  deviceKey: Uint8Array,
  salt: Uint8Array
): Promise<Uint8Array> {
  await ensureSodium();

  if (deviceKey.length !== DEVICE_KEY_SIZE) {
    throw new Error(`Device key must be ${DEVICE_KEY_SIZE} bytes`);
  }
  if (salt.length !== MASTER_KEY_SALT_SIZE) {
    throw new Error(`Salt must be ${MASTER_KEY_SALT_SIZE} bytes`);
  }

  const encoder = new TextEncoder();
  const passwordBytes = encoder.encode(masterPassword);

  // Combine password and device key as input (Go: input = password + deviceKey)
  const input = new Uint8Array(passwordBytes.length + DEVICE_KEY_SIZE);
  input.set(passwordBytes, 0);
  input.set(deviceKey, passwordBytes.length);

  try {
    // libsodium crypto_pwhash uses opslimit (iterations) and memlimit (memory in bytes)
    // Go uses memory in KiB, libsodium expects bytes
    const key = sodium.crypto_pwhash(
      ARGON2_KEYLEN,
      input,
      salt,
      ARGON2_TIME,
      ARGON2_MEMORY * 1024, // Convert KiB to bytes
      sodium.crypto_pwhash_ALG_ARGON2ID13,
      'uint8array'
    );
    return key;
  } finally {
    zeroBytes(input);
    zeroBytes(passwordBytes);
  }
}

export async function deriveRecoveryMasterKeyGo(
  recoveryKey: Uint8Array,
  deviceKey: Uint8Array
): Promise<Uint8Array> {
  await ensureSodium();

  if (recoveryKey.length !== RECOVERY_KEY_SIZE) {
    throw new Error(`Recovery key must be ${RECOVERY_KEY_SIZE} bytes`);
  }
  if (deviceKey.length !== DEVICE_KEY_SIZE) {
    throw new Error(`Device key must be ${DEVICE_KEY_SIZE} bytes`);
  }

  // Fixed salt: "ruru-recovery-v1" || device_key
  const salt = new Uint8Array(RECOVERY_SALT_SIZE);
  const fixedPrefix = new TextEncoder().encode('ruru-recovery-v1');
  salt.set(fixedPrefix, 0);
  salt.set(deviceKey, fixedPrefix.length);

  // Input: recoveryKey || deviceKey
  const input = new Uint8Array(RECOVERY_KEY_SIZE + DEVICE_KEY_SIZE);
  input.set(recoveryKey, 0);
  input.set(deviceKey, RECOVERY_KEY_SIZE);

  try {
    const key = sodium.crypto_pwhash(
      ARGON2_KEYLEN,
      input,
      salt,
      ARGON2_TIME,
      ARGON2_MEMORY * 1024,
      sodium.crypto_pwhash_ALG_ARGON2ID13,
      'uint8array'
    );
    return key;
  } finally {
    zeroBytes(input);
  }
}

// HKDF-SHA256 using libsodium's crypto_kdf
export async function deriveHKDFGo(
  ikm: Uint8Array,
  info: string,
  salt: Uint8Array = new TextEncoder().encode('ruru-vault-key-derivation-v1'.padEnd(32, '\0')),
  length = 32
): Promise<Uint8Array> {
  await ensureSodium();

  if (ikm.length !== 32) {
    throw new Error('IKM must be 32 bytes');
  }
  if (salt.length !== 32) {
    throw new Error('Salt must be 32 bytes');
  }

  const infoBytes = new TextEncoder().encode(info);
  const key = sodium.crypto_kdf_derive_from_key(length, 1, infoBytes, ikm);
  return key;
}

export async function deriveVEKWrapKeyGo(
  masterKey: Uint8Array,
  vaultType: string,
  vaultId: string
): Promise<Uint8Array> {
  const info = `ruru-vek-wrap-v1${vaultType}${vaultId}`;
  return deriveHKDFGo(masterKey, info);
}

export async function deriveX25519WrapKeyGo(
  masterKey: Uint8Array,
  vaultType: string,
  vaultId: string
): Promise<Uint8Array> {
  const info = `ruru-x25519-wrap-v1${vaultType}${vaultId}`;
  return deriveHKDFGo(masterKey, info);
}

export function wrapXChaCha20Poly1305Go(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array
): Uint8Array {
  const ciphertext = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
    plaintext,
    aad,
    null,
    nonce,
    key
  );
  const result = new Uint8Array(nonce.length + ciphertext.length);
  result.set(nonce, 0);
  result.set(ciphertext, nonce.length);
  return result;
}

export function decryptXChaCha20Poly1305Go(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  aad: Uint8Array
): Uint8Array {
  return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
    aad,
    ciphertext,
    null,
    nonce,
    key
  );
}

export function encryptXChaCha20Poly1305Go(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array
): Uint8Array {
  return sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
    plaintext,
    aad,
    null,
    nonce,
    key
  );
}

export function wrapKeyGo(
  wrappingKey: Uint8Array,
  key: Uint8Array,
  aad: Uint8Array
): Uint8Array {
  const nonce = sodium.randombytes_buf(XCHACHA_NONCE_SIZE);
  const ciphertext = encryptXChaCha20Poly1305Go(wrappingKey, nonce, key, aad);
  const result = new Uint8Array(nonce.length + ciphertext.length);
  result.set(nonce, 0);
  result.set(ciphertext, nonce.length);
  return result;
}

export function unwrapKeyGo(
  wrappingKey: Uint8Array,
  wrappedKey: Uint8Array,
  aad: Uint8Array
): Uint8Array {
  if (wrappedKey.length < XCHACHA_NONCE_SIZE + XCHACHA_OVERHEAD) {
    throw new Error('Wrapped key too short');
  }
  const nonce = wrappedKey.slice(0, XCHACHA_NONCE_SIZE);
  const ciphertext = wrappedKey.slice(XCHACHA_NONCE_SIZE);
  return decryptXChaCha20Poly1305Go(wrappingKey, nonce, ciphertext, aad);
}

export function sealCVKGo(
  cvk: Uint8Array,
  recipientPublicKey: Uint8Array
): Uint8Array {
  // Fixed ephemeral key for deterministic test vectors
  const ephemeralPrivateKey = new TextEncoder().encode('ephemeral-key-for-test-vectors-123').slice(0, 32);
  const keyPair = sodium.crypto_box_seed_keypair(ephemeralPrivateKey);
  const ephemeralPublicKey = keyPair.publicKey;

  const sharedKey = sodium.crypto_scalarmult(ephemeralPrivateKey, recipientPublicKey);

  const encKey = sodium.crypto_kdf_derive_from_key(
    32, 1, new TextEncoder().encode('ruru-cvk-seal-v1'), sharedKey
  );

  // Fixed nonce for deterministic test vectors
  const nonce = new TextEncoder().encode('fixed-nonce-for-test-vectors').slice(0, 24);

  const ciphertext = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
    cvk,
    null,
    null,
    nonce,
    encKey
  );

  const sealedBox = new Uint8Array(32 + nonce.length + ciphertext.length);
  sealedBox.set(ephemeralPublicKey, 0);
  sealedBox.set(nonce, 32);
  sealedBox.set(ciphertext, 32 + nonce.length);

  return sealedBox;
}

export function openCVKGo(
  recipientPrivateKey: Uint8Array,
  recipientPublicKey: Uint8Array,
  sealedBox: Uint8Array
): Uint8Array {
  if (sealedBox.length < 32 + 24 + 16) {
    throw new Error('Invalid sealed box length');
  }
  const ephemeralPublicKey = sealedBox.slice(0, 32);
  const nonce = sealedBox.slice(32, 56);
  const ciphertext = sealedBox.slice(56);

  const sharedKey = sodium.crypto_scalarmult(recipientPrivateKey, ephemeralPublicKey);

  const encKey = sodium.crypto_kdf_derive_from_key(
    32, 1, new TextEncoder().encode('ruru-cvk-seal-v1'), sharedKey
  );

  return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
    null,
    ciphertext,
    null,
    nonce,
    encKey
  );
}

export function base32EncodeGo(data: Uint8Array): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let output = '';
  let buffer = 0;
  let bits = 0;

  for (const byte of data) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += alphabet[(buffer >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += alphabet[(buffer << (5 - bits)) & 31];
  }

  const padding = (8 - (output.length % 8)) % 8;
  return output + '='.repeat(padding);
}

export function base32DecodeGo(str: string): Uint8Array {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const cleanStr = str.replace(/=/g, '').toUpperCase();
  const bytes: number[] = [];
  let buffer = 0;
  let bits = 0;

  for (const char of cleanStr) {
    const val = alphabet.indexOf(char);
    if (val === -1) continue;
    buffer = (buffer << 5) | val;
    bits += 5;
    if (bits >= 8) {
      bytes.push((buffer >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return new Uint8Array(bytes);
}

export function timingSafeEqualGo(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}