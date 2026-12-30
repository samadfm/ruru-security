// SPDX-License-Identifier: AGPL-3.0-only
// Client-side zero-knowledge cryptography for the Ruru console password vault.
// Uses WebCrypto (PBKDF2-HMAC-SHA256, HKDF-SHA256, AES-256-GCM) with 24-byte
// nonces (12-byte IV + 12-byte per-message HKDF salt) and AAD binding
// tenant_id:client_id:item_id:field_name. The server never sees plaintext.

export const MIN_MASTER_PASSWORD_LENGTH = 12;
export const PBKDF2_ITERATIONS = 600_000;
export const VAULT_AAD_VERSION = 2;
export const VAULT_KEY_SIZE = 32;
export const VAULT_NONCE_SIZE = 24;
export const VAULT_GCM_IV_SIZE = 12;
export const VAULT_HKDF_SALT_SIZE = 12;

export type VaultItemKind = 'password' | 'note' | 'card' | 'identity';

export interface VaultCardPayload {
  readonly cardholder_name: string;
  readonly number: string;
  readonly expiry: string;
  readonly cvv: string;
  readonly brand?: string;
}

export interface VaultIdentityPayload {
  readonly full_name: string;
  readonly email: string;
  readonly phone: string;
  readonly address: string;
  readonly company?: string;
}

export interface VaultItemPayload {
  readonly name: string;
  readonly folder?: string;
  readonly favourite?: boolean;
  readonly username?: string;
  readonly password?: string;
  readonly url?: string;
  readonly totp_secret?: string;
  readonly notes?: string;
  readonly card?: VaultCardPayload;
  readonly identity?: VaultIdentityPayload;
}

export interface DecryptedVaultItem {
  readonly id: string;
  readonly tenant_id: string;
  readonly client_id: string;
  readonly vault_header_id: string;
  readonly type: VaultItemKind;
  readonly payload: VaultItemPayload;
  readonly sync_version: number;
  readonly deleted_at?: string;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface EncryptedVaultItemFields {
  readonly ciphertext: string;
  readonly nonce: string;
  readonly wrapped_key: string;
  readonly aad_version: number;
}

export interface VaultHeaderCryptoMaterial {
  readonly device_key_id: string;
  readonly argon2_params: Record<string, unknown>;
  readonly master_key_salt: string;
  readonly recovery_salt?: string;
  readonly vek_nonce: string;
  readonly wrapped_vek: string;
  readonly recovery_wrapped_vek?: string;
}

export interface CreatedPersonalVaultBundle {
  readonly payload: {
    readonly vault_type: 'personal';
    readonly device_key_id: string;
    readonly argon2_params: Record<string, unknown>;
    readonly master_key_salt: string;
    readonly recovery_salt: string;
    readonly vek_nonce: string;
    readonly wrapped_vek: string;
    readonly recovery_wrapped_vek: string;
  };
  readonly vek: Uint8Array;
  readonly recoveryKeyFormatted: string;
}

export interface EncryptedRuruExport {
  readonly format: 'ruru-vault-export';
  readonly version: 1;
  readonly encrypted: true;
  readonly exported_at: string;
  readonly kdf: {
    readonly algorithm: 'pbkdf2-sha256';
    readonly iterations: number;
    readonly salt_b64: string;
  };
  readonly nonce_b64: string;
  readonly ciphertext_b64: string;
}

export interface PlainRuruExportItem {
  readonly type: VaultItemKind;
  readonly name: string;
  readonly folder?: string;
  readonly favourite?: boolean;
  readonly username?: string;
  readonly password?: string;
  readonly url?: string;
  readonly totp_secret?: string;
  readonly notes?: string;
  readonly card?: VaultCardPayload;
  readonly identity?: VaultIdentityPayload;
}

export interface PlainRuruExport {
  readonly format: 'ruru-vault-export';
  readonly version: 1;
  readonly encrypted: false;
  readonly exported_at: string;
  readonly folders: readonly string[];
  readonly items: readonly PlainRuruExportItem[];
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();
const base32Alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function zeroBytes(buf: Uint8Array | null | undefined): void {
  if (!buf) return;
  buf.fill(0);
}

export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  crypto.getRandomValues(out);
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function formatRecoveryKey(raw: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let encoded = '';
  for (let i = 0; i < raw.length; i++) {
    value = (value << 8) | raw[i]!;
    bits += 8;
    while (bits >= 5) {
      encoded += base32Alphabet[(value >>> (bits - 5)) & 31]!;
      bits -= 5;
    }
  }
  if (bits > 0) {
    encoded += base32Alphabet[(value << (5 - bits)) & 31]!;
  }
  const groups: string[] = [];
  for (let i = 0; i < encoded.length; i += 4) {
    groups.push(encoded.slice(i, i + 4));
  }
  return groups.join('-');
}

export function parseRecoveryKey(formatted: string): Uint8Array {
  const cleaned = formatted.trim().replace(/[\s-]+/g, '').toUpperCase();
  if (cleaned.length === 0) {
    throw new Error('Enter your recovery key.');
  }
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of cleaned) {
    const idx = base32Alphabet.indexOf(ch);
    if (idx === -1) {
      throw new Error('Recovery key contains invalid characters.');
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((value >>> bits) & 0xff);
    }
  }
  if (out.length !== VAULT_KEY_SIZE) {
    throw new Error('Recovery key length is invalid.');
  }
  return new Uint8Array(out);
}

export function buildItemAAD(
  tenantId: string,
  clientId: string,
  itemId: string,
  fieldName = 'item',
): Uint8Array {
  return textEncoder.encode(`${tenantId}:${clientId}:${itemId}:${fieldName}`);
}

async function derivePBKDF2Bytes(
  secretBytes: Uint8Array,
  salt: Uint8Array,
  iterations: number,
): Promise<Uint8Array> {
  const baseKey = await crypto.subtle.importKey(
    'raw',
    secretBytes as BufferSource,
    'PBKDF2',
    false,
    ['deriveBits'],
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: salt as BufferSource,
      iterations,
      hash: 'SHA-256',
    },
    baseKey,
    VAULT_KEY_SIZE * 8,
  );
  return new Uint8Array(bits);
}

async function deriveSubKey(
  rootKeyBytes: Uint8Array,
  salt: Uint8Array,
  info: string,
): Promise<CryptoKey> {
  const hkdfKey = await crypto.subtle.importKey(
    'raw',
    rootKeyBytes as BufferSource,
    'HKDF',
    false,
    ['deriveKey'],
  );
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      salt: salt as BufferSource,
      info: textEncoder.encode(info) as BufferSource,
      hash: 'SHA-256',
    },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

async function encryptWith24ByteNonce(
  keyBytes: Uint8Array,
  nonce24: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
  infoLabel: string,
): Promise<Uint8Array> {
  if (keyBytes.length !== VAULT_KEY_SIZE) {
    throw new Error('Encryption key must be 32 bytes.');
  }
  if (nonce24.length !== VAULT_NONCE_SIZE) {
    throw new Error('Nonce must be 24 bytes.');
  }
  const iv = nonce24.slice(0, VAULT_GCM_IV_SIZE);
  const hkdfSalt = nonce24.slice(VAULT_GCM_IV_SIZE, VAULT_NONCE_SIZE);
  const subKey = await deriveSubKey(keyBytes, hkdfSalt, infoLabel);
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource, additionalData: aad as BufferSource },
    subKey,
    plaintext as BufferSource,
  );
  return new Uint8Array(ct);
}

async function decryptWith24ByteNonce(
  keyBytes: Uint8Array,
  nonce24: Uint8Array,
  ciphertext: Uint8Array,
  aad: Uint8Array,
  infoLabel: string,
): Promise<Uint8Array> {
  if (keyBytes.length !== VAULT_KEY_SIZE) {
    throw new Error('Decryption key must be 32 bytes.');
  }
  if (nonce24.length !== VAULT_NONCE_SIZE) {
    throw new Error('Nonce must be 24 bytes.');
  }
  const iv = nonce24.slice(0, VAULT_GCM_IV_SIZE);
  const hkdfSalt = nonce24.slice(VAULT_GCM_IV_SIZE, VAULT_NONCE_SIZE);
  const subKey = await deriveSubKey(keyBytes, hkdfSalt, infoLabel);
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: iv as BufferSource, additionalData: aad as BufferSource },
    subKey,
    ciphertext as BufferSource,
  );
  return new Uint8Array(pt);
}

async function wrapKeyWithAAD(
  wrappingKey: Uint8Array,
  keyToWrap: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array> {
  const wrapNonce = randomBytes(VAULT_NONCE_SIZE);
  const wrapped = await encryptWith24ByteNonce(
    wrappingKey,
    wrapNonce,
    keyToWrap,
    aad,
    'ruru-vault-key-wrap-v1',
  );
  const combined = new Uint8Array(VAULT_NONCE_SIZE + wrapped.length);
  combined.set(wrapNonce, 0);
  combined.set(wrapped, VAULT_NONCE_SIZE);
  return combined;
}

async function unwrapKeyWithAAD(
  wrappingKey: Uint8Array,
  wrappedCombined: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array> {
  if (wrappedCombined.length < VAULT_NONCE_SIZE + 16) {
    throw new Error('Wrapped key is invalid.');
  }
  const wrapNonce = wrappedCombined.slice(0, VAULT_NONCE_SIZE);
  const ciphertext = wrappedCombined.slice(VAULT_NONCE_SIZE);
  return decryptWith24ByteNonce(
    wrappingKey,
    wrapNonce,
    ciphertext,
    aad,
    'ruru-vault-key-wrap-v1',
  );
}

function getIterationsFromHeader(header: VaultHeaderCryptoMaterial): number {
  const raw = header.argon2_params?.pbkdf2_iterations;
  if (typeof raw === 'number' && Number.isInteger(raw) && raw >= 100_000) {
    return raw;
  }
  return PBKDF2_ITERATIONS;
}

export async function createPersonalVaultCrypto(
  masterPassword: string,
  deviceKeyId: string,
  iterations = PBKDF2_ITERATIONS,
): Promise<CreatedPersonalVaultBundle> {
  if (masterPassword.length < MIN_MASTER_PASSWORD_LENGTH) {
    throw new Error(`Master password must be at least ${MIN_MASTER_PASSWORD_LENGTH} characters.`);
  }
  const cleanDeviceId = deviceKeyId.trim() || `console-${crypto.randomUUID()}`;
  const masterKeySalt = randomBytes(VAULT_KEY_SIZE);
  const recoverySalt = randomBytes(VAULT_KEY_SIZE);
  const vekNonce = randomBytes(VAULT_NONCE_SIZE);
  const vek = randomBytes(VAULT_KEY_SIZE);
  const recoveryKey = randomBytes(VAULT_KEY_SIZE);
  const pwBytes = textEncoder.encode(masterPassword);

  const masterKey = await derivePBKDF2Bytes(pwBytes, masterKeySalt, iterations);
  const recoveryMasterKey = await derivePBKDF2Bytes(recoveryKey, recoverySalt, iterations);
  const aad = textEncoder.encode(`ruru-vault-vek-v1:${cleanDeviceId}`);

  try {
    const wrappedVek = await wrapKeyWithAAD(masterKey, vek, aad);
    const recoveryWrappedVek = await wrapKeyWithAAD(recoveryMasterKey, vek, aad);
    const recoveryKeyFormatted = formatRecoveryKey(recoveryKey);

    return {
      payload: {
        vault_type: 'personal',
        device_key_id: cleanDeviceId,
        argon2_params: {
          algorithm: 'argon2id',
          memory: 67_108_864,
          iterations: 3,
          parallelism: 4,
          salt_len: 32,
          key_len: 32,
          kdf_suite: 'webcrypto-pbkdf2-aesgcm-v1',
          pbkdf2_iterations: iterations,
        },
        master_key_salt: bytesToBase64(masterKeySalt),
        recovery_salt: bytesToBase64(recoverySalt),
        vek_nonce: bytesToBase64(vekNonce),
        wrapped_vek: bytesToBase64(wrappedVek),
        recovery_wrapped_vek: bytesToBase64(recoveryWrappedVek),
      },
      vek,
      recoveryKeyFormatted,
    };
  } finally {
    zeroBytes(pwBytes);
    zeroBytes(masterKey);
    zeroBytes(recoveryMasterKey);
    zeroBytes(recoveryKey);
  }
}

export async function unlockVaultWithMasterPassword(
  header: VaultHeaderCryptoMaterial,
  masterPassword: string,
): Promise<Uint8Array> {
  if (!masterPassword) {
    throw new Error('Enter your master password.');
  }
  const salt = base64ToBytes(header.master_key_salt);
  const wrappedVek = base64ToBytes(header.wrapped_vek);
  const iterations = getIterationsFromHeader(header);
  const pwBytes = textEncoder.encode(masterPassword);
  const masterKey = await derivePBKDF2Bytes(pwBytes, salt, iterations);
  const aad = textEncoder.encode(`ruru-vault-vek-v1:${header.device_key_id}`);
  try {
    return await unwrapKeyWithAAD(masterKey, wrappedVek, aad);
  } catch {
    throw new Error('Incorrect master password. Check your password and try again.');
  } finally {
    zeroBytes(pwBytes);
    zeroBytes(masterKey);
  }
}

export async function unlockVaultWithRecoveryKey(
  header: VaultHeaderCryptoMaterial,
  recoveryKeyFormatted: string,
): Promise<Uint8Array> {
  if (!header.recovery_wrapped_vek || !header.recovery_salt) {
    throw new Error('This vault does not have a recovery key configured.');
  }
  const recoveryKey = parseRecoveryKey(recoveryKeyFormatted);
  const recoverySalt = base64ToBytes(header.recovery_salt);
  const recoveryWrapped = base64ToBytes(header.recovery_wrapped_vek);
  const iterations = getIterationsFromHeader(header);
  const recoveryMasterKey = await derivePBKDF2Bytes(recoveryKey, recoverySalt, iterations);
  const aad = textEncoder.encode(`ruru-vault-vek-v1:${header.device_key_id}`);
  try {
    return await unwrapKeyWithAAD(recoveryMasterKey, recoveryWrapped, aad);
  } catch {
    throw new Error('Recovery key did not match this vault.');
  } finally {
    zeroBytes(recoveryKey);
    zeroBytes(recoveryMasterKey);
  }
}

export async function encryptVaultItem(
  vek: Uint8Array,
  tenantId: string,
  clientId: string,
  itemId: string,
  payload: VaultItemPayload,
): Promise<EncryptedVaultItemFields> {
  const iek = randomBytes(VAULT_KEY_SIZE);
  const nonce = randomBytes(VAULT_NONCE_SIZE);
  const aad = buildItemAAD(tenantId, clientId, itemId, 'item');
  const plaintext = textEncoder.encode(JSON.stringify(payload));
  try {
    const ciphertext = await encryptWith24ByteNonce(
      iek,
      nonce,
      plaintext,
      aad,
      'ruru-vault-item-v1',
    );
    const wrappedKey = await wrapKeyWithAAD(vek, iek, aad);
    return {
      ciphertext: bytesToBase64(ciphertext),
      nonce: bytesToBase64(nonce),
      wrapped_key: bytesToBase64(wrappedKey),
      aad_version: VAULT_AAD_VERSION,
    };
  } finally {
    zeroBytes(iek);
    zeroBytes(plaintext);
  }
}

export async function decryptVaultItem(
  vek: Uint8Array,
  tenantId: string,
  clientId: string,
  itemId: string,
  ciphertextB64: string,
  nonceB64: string,
  wrappedKeyB64: string,
): Promise<VaultItemPayload> {
  const aad = buildItemAAD(tenantId, clientId, itemId, 'item');
  const wrappedKey = base64ToBytes(wrappedKeyB64);
  const nonce = base64ToBytes(nonceB64);
  const ciphertext = base64ToBytes(ciphertextB64);
  const iek = await unwrapKeyWithAAD(vek, wrappedKey, aad);
  try {
    const plaintext = await decryptWith24ByteNonce(
      iek,
      nonce,
      ciphertext,
      aad,
      'ruru-vault-item-v1',
    );
    try {
      const parsed = JSON.parse(textDecoder.decode(plaintext)) as VaultItemPayload;
      return parsed;
    } finally {
      zeroBytes(plaintext);
    }
  } finally {
    zeroBytes(iek);
  }
}

export function buildPlainRuruExport(items: readonly DecryptedVaultItem[]): PlainRuruExport {
  const folderSet = new Set<string>();
  const exportItems: PlainRuruExportItem[] = [];
  for (const item of items) {
    if (item.deleted_at) continue;
    const folder = item.payload.folder?.trim();
    if (folder) folderSet.add(folder);
    exportItems.push({
      type: item.type,
      name: item.payload.name,
      ...(folder ? { folder } : {}),
      ...(item.payload.favourite ? { favourite: true } : {}),
      ...(item.payload.username ? { username: item.payload.username } : {}),
      ...(item.payload.password ? { password: item.payload.password } : {}),
      ...(item.payload.url ? { url: item.payload.url } : {}),
      ...(item.payload.totp_secret ? { totp_secret: item.payload.totp_secret } : {}),
      ...(item.payload.notes ? { notes: item.payload.notes } : {}),
      ...(item.payload.card ? { card: item.payload.card } : {}),
      ...(item.payload.identity ? { identity: item.payload.identity } : {}),
    });
  }
  return {
    format: 'ruru-vault-export',
    version: 1,
    encrypted: false,
    exported_at: new Date().toISOString(),
    folders: Array.from(folderSet).sort(),
    items: exportItems,
  };
}

export async function encryptRuruExport(
  items: readonly DecryptedVaultItem[],
  passphrase: string,
  iterations = PBKDF2_ITERATIONS,
): Promise<EncryptedRuruExport> {
  if (passphrase.length < MIN_MASTER_PASSWORD_LENGTH) {
    throw new Error(`Export password must be at least ${MIN_MASTER_PASSWORD_LENGTH} characters.`);
  }
  const plain = buildPlainRuruExport(items);
  const salt = randomBytes(VAULT_KEY_SIZE);
  const nonce = randomBytes(VAULT_NONCE_SIZE);
  const pwBytes = textEncoder.encode(passphrase);
  const exportKey = await derivePBKDF2Bytes(pwBytes, salt, iterations);
  const plaintext = textEncoder.encode(JSON.stringify(plain));
  const aad = textEncoder.encode('ruru-vault-export-v1');
  try {
    const ciphertext = await encryptWith24ByteNonce(
      exportKey,
      nonce,
      plaintext,
      aad,
      'ruru-vault-export-v1',
    );
    return {
      format: 'ruru-vault-export',
      version: 1,
      encrypted: true,
      exported_at: plain.exported_at,
      kdf: {
        algorithm: 'pbkdf2-sha256',
        iterations,
        salt_b64: bytesToBase64(salt),
      },
      nonce_b64: bytesToBase64(nonce),
      ciphertext_b64: bytesToBase64(ciphertext),
    };
  } finally {
    zeroBytes(pwBytes);
    zeroBytes(exportKey);
    zeroBytes(plaintext);
  }
}

export async function decryptRuruExport(
  exportDoc: EncryptedRuruExport,
  passphrase: string,
): Promise<PlainRuruExport> {
  if (!passphrase) {
    throw new Error('Enter the password used to encrypt this export file.');
  }
  if (exportDoc.format !== 'ruru-vault-export' || exportDoc.encrypted !== true) {
    throw new Error('File is not a valid encrypted Ruru vault export.');
  }
  const salt = base64ToBytes(exportDoc.kdf.salt_b64);
  const nonce = base64ToBytes(exportDoc.nonce_b64);
  const ciphertext = base64ToBytes(exportDoc.ciphertext_b64);
  const iterations = Math.max(100_000, Number(exportDoc.kdf.iterations) || PBKDF2_ITERATIONS);
  const pwBytes = textEncoder.encode(passphrase);
  const exportKey = await derivePBKDF2Bytes(pwBytes, salt, iterations);
  const aad = textEncoder.encode('ruru-vault-export-v1');
  try {
    const plaintext = await decryptWith24ByteNonce(
      exportKey,
      nonce,
      ciphertext,
      aad,
      'ruru-vault-export-v1',
    );
    try {
      return JSON.parse(textDecoder.decode(plaintext)) as PlainRuruExport;
    } finally {
      zeroBytes(plaintext);
    }
  } catch {
    throw new Error('Could not decrypt export file. Check the export password.');
  } finally {
    zeroBytes(pwBytes);
    zeroBytes(exportKey);
  }
}
