import * as sodium from 'libsodium-wrappers-sumo';
import {
  Argon2Params,
  DEFAULT_ARGON2_PARAMS,
  CRYPTO_CONSTANTS,
  PersonalVaultHeader,
  ClientVaultHeader,
  VaultItem,
  ItemData,
} from '../types/vault';

let sodiumReady = false;

async function ensureSodium(): Promise<void> {
  if (!sodiumReady) {
    await sodium.ready;
    sodiumReady = true;
  }
}

export function randomBytes(length: number): Uint8Array {
  return sodium.randombytes_buf(length);
}

export async function generateTOTP(secret: string, timeStep = 30, digits = 6): Promise<string> {
  const base32Chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let buffer = 0;
  let bits = 0;
  const key: number[] = [];

  for (const char of secret.toUpperCase().replace(/=/g, '')) {
    const val = base32Chars.indexOf(char);
    if (val === -1) continue;
    buffer = (buffer << 5) | val;
    bits += 5;
    if (bits >= 8) {
      key.push((buffer >> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  let counter = Math.floor(Date.now() / 1000 / timeStep);
  const counterBytes = new Uint8Array(8);
  for (let i = 7; i >= 0; i--) {
    counterBytes[i] = counter & 0xff;
    counter >>>= 8;
  }

  const hmacKey = await crypto.subtle.importKey(
    'raw',
    new Uint8Array(key),
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign']
  );

  const hmac = await crypto.subtle.sign('HMAC', hmacKey, counterBytes);
  const hmacBytes = new Uint8Array(hmac);
  const lastByte = hmacBytes[hmacBytes.length - 1];
  const offset = (lastByte !== undefined ? lastByte : 0) & 0x0f;
  const b0 = hmacBytes[offset];
  const b1 = hmacBytes[offset + 1];
  const b2 = hmacBytes[offset + 2];
  const b3 = hmacBytes[offset + 3];
  const code =
    (((b0 !== undefined ? b0 : 0) & 0x7f) << 24) |
    (((b1 !== undefined ? b1 : 0) & 0xff) << 16) |
    (((b2 !== undefined ? b2 : 0) & 0xff) << 8) |
    ((b3 !== undefined ? b3 : 0) & 0xff);

  const otp = (code % Math.pow(10, digits)).toString().padStart(digits, '0');
  return otp;
}

export function generateDeviceKey(): Uint8Array {
  return randomBytes(CRYPTO_CONSTANTS.DEVICE_KEY_SIZE);
}

export function generateRecoveryKey(): Uint8Array {
  return randomBytes(CRYPTO_CONSTANTS.RECOVERY_KEY_SIZE);
}

export function generateMasterKeySalt(): Uint8Array {
  return randomBytes(CRYPTO_CONSTANTS.MASTER_KEY_SALT_SIZE);
}

export function generateRecoverySalt(): Uint8Array {
  return randomBytes(CRYPTO_CONSTANTS.RECOVERY_SALT_SIZE);
}

export function generateNonce(): Uint8Array {
  return randomBytes(CRYPTO_CONSTANTS.XCHACHA_NONCE_SIZE);
}

export async function deriveMasterKey(
  masterPassword: string,
  salt: Uint8Array,
  params: Argon2Params = DEFAULT_ARGON2_PARAMS
): Promise<Uint8Array> {
  await ensureSodium();

  if (salt.length !== CRYPTO_CONSTANTS.MASTER_KEY_SALT_SIZE) {
    throw new Error(`Salt must be ${CRYPTO_CONSTANTS.MASTER_KEY_SALT_SIZE} bytes`);
  }
  if (params.algorithm !== 'argon2id') {
    throw new Error('Only argon2id algorithm is supported');
  }

  const encoder = new TextEncoder();
  const passwordBytes = encoder.encode(masterPassword);

  try {
    const key = sodium.crypto_pwhash(
      params.key_len,
      passwordBytes,
      salt,
      params.iterations,
      params.memory,
      sodium.crypto_pwhash_ALG_ARGON2ID13,
      'uint8array'
    );
    return key;
  } finally {
    zeroBytes(passwordBytes);
  }
}

export async function deriveRecoveryMasterKey(
  recoveryKey: Uint8Array,
  recoverySalt: Uint8Array,
  params: Argon2Params = DEFAULT_ARGON2_PARAMS
): Promise<Uint8Array> {
  await ensureSodium();

  if (recoveryKey.length !== CRYPTO_CONSTANTS.RECOVERY_KEY_SIZE) {
    throw new Error(`Recovery key must be ${CRYPTO_CONSTANTS.RECOVERY_KEY_SIZE} bytes`);
  }
  if (recoverySalt.length !== CRYPTO_CONSTANTS.RECOVERY_SALT_SIZE) {
    throw new Error(`Recovery salt must be ${CRYPTO_CONSTANTS.RECOVERY_SALT_SIZE} bytes`);
  }
  if (params.algorithm !== 'argon2id') {
    throw new Error('Only argon2id algorithm is supported');
  }

  try {
    const key = sodium.crypto_pwhash(
      params.key_len,
      recoveryKey,
      recoverySalt,
      params.iterations,
      params.memory,
      sodium.crypto_pwhash_ALG_ARGON2ID13,
      'uint8array'
    );
    return key;
  } finally {
    zeroBytes(recoveryKey);
  }
}

export async function deriveHKDF(
  ikm: Uint8Array,
  info: string,
  salt: Uint8Array = new TextEncoder().encode('ruru-vault-key-derivation-v1'),
  length = 32
): Promise<Uint8Array> {
  if (ikm.length !== 32) {
    throw new Error('IKM must be 32 bytes');
  }
  if (salt.length === 0) {
    throw new Error('Salt must not be empty');
  }

  const infoBytes = new TextEncoder().encode(info);
  const baseKey = await crypto.subtle.importKey('raw', ikm as BufferSource, 'HKDF', false, [
    'deriveBits',
  ]);
  const derivedBits = await crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: salt as BufferSource,
      info: infoBytes as BufferSource,
    },
    baseKey,
    length * 8
  );
  return new Uint8Array(derivedBits);
}

export async function deriveVEKWrapKey(
  masterKey: Uint8Array,
  vaultType: 'personal' | 'client',
  vaultId: string
): Promise<Uint8Array> {
  const info = `ruru-vek-wrap-v1${vaultType}${vaultId}`;
  return deriveHKDF(masterKey, info);
}

export async function deriveRecoveryVEKWrapKey(
  recoveryMasterKey: Uint8Array,
  vaultType: 'personal' | 'client',
  vaultId: string
): Promise<Uint8Array> {
  const info = `ruru-vek-wrap-v1${vaultType}${vaultId}`;
  return deriveHKDF(recoveryMasterKey, info);
}

export async function deriveX25519WrapKey(
  masterKey: Uint8Array,
  vaultType: 'personal' | 'client',
  vaultId: string
): Promise<Uint8Array> {
  const info = `ruru-x25519-wrap-v1${vaultType}${vaultId}`;
  return deriveHKDF(masterKey, info);
}

export function generateX25519KeyPair(): { publicKey: Uint8Array; privateKey: Uint8Array } {
  const keyPair = sodium.crypto_box_keypair();
  return {
    publicKey: keyPair.publicKey,
    privateKey: keyPair.privateKey,
  };
}

export function wrapX25519PrivateKey(
  wrappingKey: Uint8Array,
  privateKey: Uint8Array,
  aad: Uint8Array
): { wrappedKey: Uint8Array; nonce: Uint8Array } {
  if (wrappingKey.length !== CRYPTO_CONSTANTS.XCHACHA_KEY_SIZE) {
    throw new Error(`Wrapping key must be ${CRYPTO_CONSTANTS.XCHACHA_KEY_SIZE} bytes`);
  }
  if (privateKey.length !== CRYPTO_CONSTANTS.X25519_KEY_SIZE) {
    throw new Error(`X25519 private key must be ${CRYPTO_CONSTANTS.X25519_KEY_SIZE} bytes`);
  }

  const nonce = generateNonce();
  const ciphertext = encrypt(wrappingKey, nonce, privateKey, aad);

  const wrappedKey = new Uint8Array(nonce.length + ciphertext.length);
  wrappedKey.set(nonce, 0);
  wrappedKey.set(ciphertext, nonce.length);
  return { wrappedKey, nonce };
}

export function unwrapX25519PrivateKey(
  wrappingKey: Uint8Array,
  wrappedKey: Uint8Array,
  aad: Uint8Array
): Uint8Array {
  if (wrappingKey.length !== CRYPTO_CONSTANTS.XCHACHA_KEY_SIZE) {
    throw new Error(`Wrapping key must be ${CRYPTO_CONSTANTS.XCHACHA_KEY_SIZE} bytes`);
  }
  if (wrappedKey.length < CRYPTO_CONSTANTS.XCHACHA_NONCE_SIZE + CRYPTO_CONSTANTS.XCHACHA_OVERHEAD) {
    throw new Error('Wrapped key too short');
  }

  const nonce = wrappedKey.slice(0, CRYPTO_CONSTANTS.XCHACHA_NONCE_SIZE);
  const ciphertext = wrappedKey.slice(CRYPTO_CONSTANTS.XCHACHA_NONCE_SIZE);
  return decrypt(wrappingKey, nonce, ciphertext, aad);
}

export function sealCVK(
  recipientPublicKey: Uint8Array,
  cvk: Uint8Array
): { sealedBox: Uint8Array } {
  if (recipientPublicKey.length !== CRYPTO_CONSTANTS.X25519_KEY_SIZE) {
    throw new Error(`Recipient public key must be ${CRYPTO_CONSTANTS.X25519_KEY_SIZE} bytes`);
  }
  if (cvk.length !== CRYPTO_CONSTANTS.XCHACHA_KEY_SIZE) {
    throw new Error(`CVK must be ${CRYPTO_CONSTANTS.XCHACHA_KEY_SIZE} bytes`);
  }

  const sealedBox = sodium.crypto_box_seal(cvk, recipientPublicKey);
  return { sealedBox };
}

export function openCVK(
  recipientPrivateKey: Uint8Array,
  recipientPublicKey: Uint8Array,
  sealedBox: Uint8Array
): Uint8Array {
  if (recipientPrivateKey.length !== CRYPTO_CONSTANTS.X25519_KEY_SIZE) {
    throw new Error(`Recipient private key must be ${CRYPTO_CONSTANTS.X25519_KEY_SIZE} bytes`);
  }
  if (recipientPublicKey.length !== CRYPTO_CONSTANTS.X25519_KEY_SIZE) {
    throw new Error(`Recipient public key must be ${CRYPTO_CONSTANTS.X25519_KEY_SIZE} bytes`);
  }
  if (
    sealedBox.length !==
    CRYPTO_CONSTANTS.X25519_KEY_SIZE +
      CRYPTO_CONSTANTS.XCHACHA_KEY_SIZE +
      CRYPTO_CONSTANTS.XCHACHA_OVERHEAD
  ) {
    throw new Error('Invalid sealed box length');
  }

  try {
    const cvk = sodium.crypto_box_seal_open(sealedBox, recipientPublicKey, recipientPrivateKey);
    return cvk;
  } catch {
    throw new Error('Failed to open CVK: invalid sealed box or key mismatch');
  }
}

export function encrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array
): Uint8Array {
  if (key.length !== CRYPTO_CONSTANTS.XCHACHA_KEY_SIZE) {
    throw new Error(`Key must be ${CRYPTO_CONSTANTS.XCHACHA_KEY_SIZE} bytes`);
  }
  if (nonce.length !== CRYPTO_CONSTANTS.XCHACHA_NONCE_SIZE) {
    throw new Error(`Nonce must be ${CRYPTO_CONSTANTS.XCHACHA_NONCE_SIZE} bytes`);
  }

  const ciphertext = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
    plaintext,
    aad,
    null,
    nonce,
    key
  );

  return ciphertext;
}

export function decrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  aad: Uint8Array
): Uint8Array {
  if (key.length !== CRYPTO_CONSTANTS.XCHACHA_KEY_SIZE) {
    throw new Error(`Key must be ${CRYPTO_CONSTANTS.XCHACHA_KEY_SIZE} bytes`);
  }
  if (nonce.length !== CRYPTO_CONSTANTS.XCHACHA_NONCE_SIZE) {
    throw new Error(`Nonce must be ${CRYPTO_CONSTANTS.XCHACHA_NONCE_SIZE} bytes`);
  }
  if (ciphertext.length < CRYPTO_CONSTANTS.XCHACHA_OVERHEAD) {
    throw new Error('Ciphertext too short');
  }

  try {
    const plaintext = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
      aad,
      ciphertext,
      null,
      nonce,
      key
    );
    return plaintext;
  } catch {
    throw new Error('Decrypt failed: authentication tag mismatch');
  }
}

export function wrapKey(wrappingKey: Uint8Array, key: Uint8Array, aad: Uint8Array): Uint8Array {
  if (wrappingKey.length !== CRYPTO_CONSTANTS.XCHACHA_KEY_SIZE) {
    throw new Error(`Wrapping key must be ${CRYPTO_CONSTANTS.XCHACHA_KEY_SIZE} bytes`);
  }
  if (key.length !== CRYPTO_CONSTANTS.XCHACHA_KEY_SIZE) {
    throw new Error(`Key to wrap must be ${CRYPTO_CONSTANTS.XCHACHA_KEY_SIZE} bytes`);
  }

  const nonce = generateNonce();
  const ciphertext = encrypt(wrappingKey, nonce, key, aad);

  const result = new Uint8Array(nonce.length + ciphertext.length);
  result.set(nonce, 0);
  result.set(ciphertext, nonce.length);
  return result;
}

export function unwrapKey(
  wrappingKey: Uint8Array,
  wrappedKey: Uint8Array,
  aad: Uint8Array
): Uint8Array {
  if (wrappingKey.length !== CRYPTO_CONSTANTS.XCHACHA_KEY_SIZE) {
    throw new Error(`Wrapping key must be ${CRYPTO_CONSTANTS.XCHACHA_KEY_SIZE} bytes`);
  }
  if (wrappedKey.length < CRYPTO_CONSTANTS.XCHACHA_NONCE_SIZE + CRYPTO_CONSTANTS.XCHACHA_OVERHEAD) {
    throw new Error('Wrapped key too short');
  }

  const nonce = wrappedKey.slice(0, CRYPTO_CONSTANTS.XCHACHA_NONCE_SIZE);
  const ciphertext = wrappedKey.slice(CRYPTO_CONSTANTS.XCHACHA_NONCE_SIZE);
  return decrypt(wrappingKey, nonce, ciphertext, aad);
}

function buildAAD(
  tenantId: string,
  clientId: string,
  itemId: string,
  fieldName: string
): Uint8Array {
  const aadString = `${tenantId}:${clientId}:${itemId}:${fieldName}`;
  return new TextEncoder().encode(aadString);
}

export function encryptItem(
  wrappingKey: Uint8Array,
  item: ItemData,
  tenantId: string,
  clientId: string,
  itemId: string
): {
  ciphertext: Uint8Array;
  nonce: Uint8Array;
  wrappedKey: Uint8Array;
} {
  const itemKey = randomBytes(CRYPTO_CONSTANTS.XCHACHA_KEY_SIZE);
  const nonce = generateNonce();

  const encoder = new TextEncoder();
  const plaintext = encoder.encode(JSON.stringify(item));

  const aad = buildAAD(tenantId, clientId, itemId, 'item');
  try {
    const ciphertext = encrypt(itemKey, nonce, plaintext, aad);
    const wrappedKey = wrapKey(wrappingKey, itemKey, aad);
    return { ciphertext, nonce, wrappedKey };
  } finally {
    zeroBytes(itemKey);
    zeroBytes(plaintext);
  }
}

export function decryptItem(
  wrappingKey: Uint8Array,
  ciphertext: Uint8Array,
  nonce: Uint8Array,
  wrappedKey: Uint8Array,
  tenantId: string,
  clientId: string,
  itemId: string
): ItemData {
  const aad = buildAAD(tenantId, clientId, itemId, 'item');
  const itemKey = unwrapKey(wrappingKey, wrappedKey, aad);
  const plaintext = decrypt(itemKey, nonce, ciphertext, aad);
  try {
    const decoder = new TextDecoder();
    return JSON.parse(decoder.decode(plaintext));
  } finally {
    zeroBytes(itemKey);
    zeroBytes(plaintext);
  }
}

export function personalVaultHeaderToJSON(header: PersonalVaultHeader): string {
  const serializable = {
    ...header,
    master_key_salt: Array.from(header.master_key_salt),
    recovery_salt: Array.from(header.recovery_salt),
    vek_nonce: Array.from(header.vek_nonce),
    wrapped_vek: Array.from(header.wrapped_vek),
    recovery_wrapped_vek: header.recovery_wrapped_vek
      ? Array.from(header.recovery_wrapped_vek)
      : undefined,
    wrapped_x25519_privkey: header.wrapped_x25519_privkey
      ? Array.from(header.wrapped_x25519_privkey)
      : undefined,
    x25519_wrap_nonce: header.x25519_wrap_nonce ? Array.from(header.x25519_wrap_nonce) : undefined,
  };
  return JSON.stringify(serializable);
}

export function personalVaultHeaderFromJSON(json: string): PersonalVaultHeader {
  const parsed = JSON.parse(json);
  return {
    ...parsed,
    master_key_salt: new Uint8Array(parsed.master_key_salt),
    recovery_salt: new Uint8Array(parsed.recovery_salt),
    vek_nonce: new Uint8Array(parsed.vek_nonce),
    wrapped_vek: new Uint8Array(parsed.wrapped_vek),
    recovery_wrapped_vek: parsed.recovery_wrapped_vek
      ? new Uint8Array(parsed.recovery_wrapped_vek)
      : undefined,
    wrapped_x25519_privkey: parsed.wrapped_x25519_privkey
      ? new Uint8Array(parsed.wrapped_x25519_privkey)
      : undefined,
    x25519_wrap_nonce: parsed.x25519_wrap_nonce
      ? new Uint8Array(parsed.x25519_wrap_nonce)
      : undefined,
  };
}

export function clientVaultHeaderToJSON(header: ClientVaultHeader): string {
  const serializable = {
    ...header,
    cvk_nonce: Array.from(header.cvk_nonce),
    wrapped_cvk: Array.from(header.wrapped_cvk),
    wrapped_cvks: Object.fromEntries(
      Object.entries(header.wrapped_cvks).map(([k, v]) => {
        const entry = v as { wrapped_cvk: Uint8Array; nonce: Uint8Array };
        return [k, { wrapped_cvk: Array.from(entry.wrapped_cvk), nonce: Array.from(entry.nonce) }];
      })
    ),
  };
  return JSON.stringify(serializable);
}

export function clientVaultHeaderFromJSON(json: string): ClientVaultHeader {
  const parsed = JSON.parse(json);
  return {
    ...parsed,
    cvk_nonce: new Uint8Array(parsed.cvk_nonce),
    wrapped_cvk: new Uint8Array(parsed.wrapped_cvk),
    wrapped_cvks: Object.fromEntries(
      Object.entries(parsed.wrapped_cvks).map(([k, v]) => {
        const entry = v as { wrapped_cvk: number[]; nonce: number[] };
        return [
          k,
          { wrapped_cvk: new Uint8Array(entry.wrapped_cvk), nonce: new Uint8Array(entry.nonce) },
        ];
      })
    ),
  };
}

export function vaultItemToJSON(item: VaultItem): string {
  const serializable = {
    ...item,
    ciphertext: Array.from(item.ciphertext),
    nonce: Array.from(item.nonce),
    wrapped_key: Array.from(item.wrapped_key),
  };
  return JSON.stringify(serializable);
}

export function vaultItemFromJSON(json: string): VaultItem {
  const parsed = JSON.parse(json);
  return {
    ...parsed,
    ciphertext: new Uint8Array(parsed.ciphertext),
    nonce: new Uint8Array(parsed.nonce),
    wrapped_key: new Uint8Array(parsed.wrapped_key),
  };
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    const byteVal = bytes[i];
    if (byteVal !== undefined) {
      binary += String.fromCharCode(byteVal);
    }
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

export function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
  }
  return bytes;
}

export function base32Encode(bytes: Uint8Array): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  let output = '';

  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += alphabet[(value << (5 - bits)) & 31];
  }

  const padding = (8 - (output.length % 8)) % 8;
  return output + '='.repeat(padding);
}

export function base32Decode(str: string): Uint8Array {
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

export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    const av = a[i];
    const bv = b[i];
    if (av !== undefined && bv !== undefined) {
      diff |= av ^ bv;
    }
  }
  return diff === 0;
}

export function zeroBytes(bytes: Uint8Array): void {
  bytes.fill(0);
}

// Test-only export for buildAAD function
export const __testBuildAAD = buildAAD;
