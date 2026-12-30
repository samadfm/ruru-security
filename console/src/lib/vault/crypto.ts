// SPDX-License-Identifier: AGPL-3.0-only
// Client-side zero-knowledge cryptography for the Ruru console password vault.
// Byte-compatible with Go internal/passwordvault and docs/design/vault-key-hierarchy.md:
// Argon2id (memory >= 64 MiB, iterations >= 3, p = 4) running in a Web Worker,
// HKDF-SHA256 for VEK wrap key derivation, and XChaCha20-Poly1305 with 24-byte
// nonces and AAD binding (tenant_id:client_id:item_id:field_name).

import { argon2id } from '@noble/hashes/argon2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';

export const MIN_MASTER_PASSWORD_LENGTH = 12;
export const ARGON2_MIN_MEMORY_BYTES = 64 * 1024 * 1024; // 67,108,864 bytes (64 MiB)
export const ARGON2_MIN_MEMORY_KIB = 64 * 1024; // 65,536 KiB (64 MiB)
export const ARGON2_MIN_ITERATIONS = 3;
export const ARGON2_DEFAULT_PARALLELISM = 4;
export const VAULT_AAD_VERSION = 2;
export const VAULT_KEY_SIZE = 32;
export const VAULT_NONCE_SIZE = 24;
export const VAULT_TAG_SIZE = 16;

export const HKDF_DOMAIN_LABEL = 'ruru-vault-key-derivation-v1';
export const HKDF_VEK_WRAP_INFO_PREFIX = 'ruru-vek-wrap-v1';
export const VEK_WRAP_AAD_PREFIX = 'ruru-vault-vek-v1:';
export const EXPORT_AAD_LABEL = 'ruru-vault-export-v1';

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

export type VaultArgon2HeaderParams = {
  readonly algorithm: 'argon2id';
  readonly memory: number; // bytes (>= 64 MiB) for server validateArgon2Params
  readonly iterations: number; // >= 3
  readonly parallelism: number; // >= 1
  readonly salt_len: number; // 32
  readonly key_len: number; // 32
};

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
    readonly argon2_params: VaultArgon2HeaderParams;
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
    readonly algorithm: 'argon2id';
    readonly memory: number; // bytes (>= 64 MiB)
    readonly iterations: number;
    readonly parallelism: number;
    readonly salt_len: number;
    readonly key_len: number;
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

export interface ParsedArgon2Params {
  readonly t: number;
  readonly mKiB: number;
  readonly p: number;
  readonly dkLen: number;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();
const base32Alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

let workerRequestSeq = 0;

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

export function buildVEKWrapAAD(deviceKeyId: string): Uint8Array {
  return textEncoder.encode(`${VEK_WRAP_AAD_PREFIX}${deviceKeyId}`);
}

export function buildItemAAD(
  tenantId: string,
  clientId: string,
  itemId: string,
  fieldName = 'item',
): Uint8Array {
  return textEncoder.encode(`${tenantId}:${clientId}:${itemId}:${fieldName}`);
}

// Validates and normalizes Argon2id parameters from a vault or export header.
// Refuses non-argon2id algorithms and parameters below 64 MiB or 3 iterations.
export function parseAndValidateArgon2Params(raw: Record<string, unknown> | undefined): ParsedArgon2Params {
  if (!raw || typeof raw !== 'object') {
    throw new Error('Vault header is missing Argon2id parameters.');
  }
  if (raw.algorithm !== undefined && raw.algorithm !== 'argon2id') {
    throw new Error('Unsupported vault key derivation algorithm; expected argon2id.');
  }
  const iterations = Number(raw.iterations ?? raw.time);
  const rawMemory = Number(raw.memory);
  const parallelism = Number(raw.parallelism ?? raw.threads ?? ARGON2_DEFAULT_PARALLELISM);
  const dkLen = Number(raw.key_len ?? raw.keylen ?? VAULT_KEY_SIZE);

  if (!Number.isInteger(iterations) || iterations < ARGON2_MIN_ITERATIONS) {
    throw new Error(`Argon2id iterations must be at least ${ARGON2_MIN_ITERATIONS}.`);
  }
  if (!Number.isFinite(rawMemory) || rawMemory <= 0) {
    throw new Error('Invalid Argon2id memory parameter.');
  }
  // Server headers store memory in bytes (67,108,864 = 64 MiB); Go passwordvault
  // struct uses KiB (65,536 = 64 MiB). Normalize to KiB and enforce >= 64 MiB.
  const mKiB = rawMemory >= 1024 * 1024 ? Math.floor(rawMemory / 1024) : Math.floor(rawMemory);
  if (mKiB < ARGON2_MIN_MEMORY_KIB) {
    throw new Error('Argon2id memory is below the 64 MiB minimum.');
  }
  if (!Number.isInteger(parallelism) || parallelism < 1) {
    throw new Error('Argon2id parallelism must be at least 1.');
  }
  if (dkLen !== VAULT_KEY_SIZE) {
    throw new Error('Argon2id key length must be 32 bytes.');
  }
  return { t: iterations, mKiB, p: parallelism, dkLen };
}

// Runs Argon2id off the main thread in a Web Worker when in a browser so 64 MiB
// key derivation never blocks rendering, falling back to direct execution in Node tests.
export async function deriveArgon2idKey(
  secretBytes: Uint8Array,
  salt: Uint8Array,
  params: ParsedArgon2Params,
): Promise<Uint8Array> {
  if (salt.length !== VAULT_KEY_SIZE) {
    throw new Error('Argon2id salt must be 32 bytes.');
  }
  if (typeof Worker !== 'undefined') {
    const worker = new Worker(new URL('./argon2.worker.ts', import.meta.url), { type: 'module' });
    const reqId = ++workerRequestSeq;
    const passwordCopy = new Uint8Array(secretBytes);
    const saltCopy = new Uint8Array(salt);
    return new Promise<Uint8Array>((resolve, reject) => {
      worker.onmessage = (event: MessageEvent<{ id: number; key?: Uint8Array; error?: string }>) => {
        if (event.data?.id !== reqId) return;
        worker.terminate();
        if (event.data.error || !event.data.key) {
          reject(new Error(event.data.error || 'Argon2id key derivation failed.'));
        } else {
          resolve(event.data.key);
        }
      };
      worker.onerror = (err) => {
        worker.terminate();
        reject(new Error(err.message || 'Argon2id worker failed.'));
      };
      worker.postMessage(
        {
          id: reqId,
          password: passwordCopy,
          salt: saltCopy,
          t: params.t,
          m: params.mKiB,
          p: params.p,
          dkLen: params.dkLen,
        },
        [passwordCopy.buffer, saltCopy.buffer],
      );
    });
  }
  return argon2id(secretBytes, salt, {
    t: params.t,
    m: params.mKiB,
    p: params.p,
    dkLen: params.dkLen,
  });
}

// Derives the 32-byte VEK wrap key via HKDF-SHA256, byte-compatible with Go
// passwordvault.DeriveVEKWrapKey and docs/design/vault-key-hierarchy.md 1.2.4.
export function deriveVEKWrapKey(
  masterKey: Uint8Array,
  vaultType: string,
  vaultId: string,
): Uint8Array {
  if (masterKey.length !== VAULT_KEY_SIZE) {
    throw new Error('Master key must be 32 bytes.');
  }
  const salt = textEncoder.encode(HKDF_DOMAIN_LABEL);
  const info = textEncoder.encode(`${HKDF_VEK_WRAP_INFO_PREFIX}${vaultType}${vaultId}`);
  return hkdf(sha256, masterKey, salt, info, VAULT_KEY_SIZE);
}

export function encryptXChaCha20Poly1305(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  if (key.length !== VAULT_KEY_SIZE) {
    throw new Error('Encryption key must be 32 bytes.');
  }
  if (nonce.length !== VAULT_NONCE_SIZE) {
    throw new Error('Nonce must be 24 bytes.');
  }
  const cipher = xchacha20poly1305(key, nonce, aad);
  return cipher.encrypt(plaintext);
}

export function decryptXChaCha20Poly1305(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  if (key.length !== VAULT_KEY_SIZE) {
    throw new Error('Decryption key must be 32 bytes.');
  }
  if (nonce.length !== VAULT_NONCE_SIZE) {
    throw new Error('Nonce must be 24 bytes.');
  }
  if (ciphertext.length < VAULT_TAG_SIZE) {
    throw new Error('Ciphertext is too short.');
  }
  const cipher = xchacha20poly1305(key, nonce, aad);
  return cipher.decrypt(ciphertext);
}

// Wraps a 32-byte key with XChaCha20-Poly1305 and AAD: returns nonce (24) || ciphertext (48) = 72 bytes.
export function wrapKeyWithAAD(
  wrappingKey: Uint8Array,
  keyToWrap: Uint8Array,
  aad: Uint8Array,
  nonceOverride?: Uint8Array,
): Uint8Array {
  const wrapNonce = nonceOverride ?? randomBytes(VAULT_NONCE_SIZE);
  const wrapped = encryptXChaCha20Poly1305(wrappingKey, wrapNonce, keyToWrap, aad);
  const combined = new Uint8Array(VAULT_NONCE_SIZE + wrapped.length);
  combined.set(wrapNonce, 0);
  combined.set(wrapped, VAULT_NONCE_SIZE);
  return combined;
}

// Unwraps a 72-byte wrapped key (nonce || ciphertext) verifying AAD.
export function unwrapKeyWithAAD(
  wrappingKey: Uint8Array,
  wrappedCombined: Uint8Array,
  aad: Uint8Array,
): Uint8Array {
  if (wrappedCombined.length < VAULT_NONCE_SIZE + VAULT_TAG_SIZE) {
    throw new Error('Wrapped key is invalid.');
  }
  const wrapNonce = wrappedCombined.slice(0, VAULT_NONCE_SIZE);
  const ciphertext = wrappedCombined.slice(VAULT_NONCE_SIZE);
  return decryptXChaCha20Poly1305(wrappingKey, wrapNonce, ciphertext, aad);
}

export function defaultArgon2HeaderParams(): VaultArgon2HeaderParams {
  return {
    algorithm: 'argon2id',
    memory: ARGON2_MIN_MEMORY_BYTES,
    iterations: ARGON2_MIN_ITERATIONS,
    parallelism: ARGON2_DEFAULT_PARALLELISM,
    salt_len: VAULT_KEY_SIZE,
    key_len: VAULT_KEY_SIZE,
  };
}

export async function createPersonalVaultCrypto(
  masterPassword: string,
  deviceKeyId: string,
): Promise<CreatedPersonalVaultBundle> {
  if (masterPassword.length < MIN_MASTER_PASSWORD_LENGTH) {
    throw new Error(`Master password must be at least ${MIN_MASTER_PASSWORD_LENGTH} characters.`);
  }
  const cleanDeviceId = deviceKeyId.trim() || `console-${crypto.randomUUID()}`;
  const headerParams = defaultArgon2HeaderParams();
  const parsedParams = parseAndValidateArgon2Params(headerParams as unknown as Record<string, unknown>);

  const masterKeySalt = randomBytes(VAULT_KEY_SIZE);
  const recoverySalt = randomBytes(VAULT_KEY_SIZE);
  const vek = randomBytes(VAULT_KEY_SIZE);
  const recoveryKey = randomBytes(VAULT_KEY_SIZE);
  const pwBytes = textEncoder.encode(masterPassword);

  const masterKey = await deriveArgon2idKey(pwBytes, masterKeySalt, parsedParams);
  const recoveryMasterKey = await deriveArgon2idKey(recoveryKey, recoverySalt, parsedParams);
  const vekWrapKey = deriveVEKWrapKey(masterKey, 'personal', cleanDeviceId);
  const recoveryWrapKey = deriveVEKWrapKey(recoveryMasterKey, 'personal', cleanDeviceId);
  const aad = buildVEKWrapAAD(cleanDeviceId);

  try {
    const vekWrapNonce = randomBytes(VAULT_NONCE_SIZE);
    const wrappedVek = wrapKeyWithAAD(vekWrapKey, vek, aad, vekWrapNonce);
    const recoveryWrappedVek = wrapKeyWithAAD(recoveryWrapKey, vek, aad);
    const recoveryKeyFormatted = formatRecoveryKey(recoveryKey);

    return {
      payload: {
        vault_type: 'personal',
        device_key_id: cleanDeviceId,
        argon2_params: headerParams,
        master_key_salt: bytesToBase64(masterKeySalt),
        recovery_salt: bytesToBase64(recoverySalt),
        vek_nonce: bytesToBase64(vekWrapNonce),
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
    zeroBytes(vekWrapKey);
    zeroBytes(recoveryWrapKey);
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
  const params = parseAndValidateArgon2Params(header.argon2_params);
  const salt = base64ToBytes(header.master_key_salt);
  const wrappedVek = base64ToBytes(header.wrapped_vek);
  const pwBytes = textEncoder.encode(masterPassword);
  const masterKey = await deriveArgon2idKey(pwBytes, salt, params);
  const vekWrapKey = deriveVEKWrapKey(masterKey, 'personal', header.device_key_id);
  const aad = buildVEKWrapAAD(header.device_key_id);
  try {
    return unwrapKeyWithAAD(vekWrapKey, wrappedVek, aad);
  } catch {
    throw new Error('Incorrect master password. Check your password and try again.');
  } finally {
    zeroBytes(pwBytes);
    zeroBytes(masterKey);
    zeroBytes(vekWrapKey);
  }
}

export async function unlockVaultWithRecoveryKey(
  header: VaultHeaderCryptoMaterial,
  recoveryKeyFormatted: string,
): Promise<Uint8Array> {
  if (!header.recovery_wrapped_vek || !header.recovery_salt) {
    throw new Error('This vault does not have a recovery key configured.');
  }
  const params = parseAndValidateArgon2Params(header.argon2_params);
  const recoveryKey = parseRecoveryKey(recoveryKeyFormatted);
  const recoverySalt = base64ToBytes(header.recovery_salt);
  const recoveryWrapped = base64ToBytes(header.recovery_wrapped_vek);
  const recoveryMasterKey = await deriveArgon2idKey(recoveryKey, recoverySalt, params);
  const recoveryWrapKey = deriveVEKWrapKey(recoveryMasterKey, 'personal', header.device_key_id);
  const aad = buildVEKWrapAAD(header.device_key_id);
  try {
    return unwrapKeyWithAAD(recoveryWrapKey, recoveryWrapped, aad);
  } catch {
    throw new Error('Recovery key did not match this vault.');
  } finally {
    zeroBytes(recoveryKey);
    zeroBytes(recoveryMasterKey);
    zeroBytes(recoveryWrapKey);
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
    const ciphertext = encryptXChaCha20Poly1305(iek, nonce, plaintext, aad);
    const wrappedKey = wrapKeyWithAAD(vek, iek, aad);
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
  const iek = unwrapKeyWithAAD(vek, wrappedKey, aad);
  try {
    const plaintext = decryptXChaCha20Poly1305(iek, nonce, ciphertext, aad);
    try {
      return JSON.parse(textDecoder.decode(plaintext)) as VaultItemPayload;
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
): Promise<EncryptedRuruExport> {
  if (passphrase.length < MIN_MASTER_PASSWORD_LENGTH) {
    throw new Error(`Export password must be at least ${MIN_MASTER_PASSWORD_LENGTH} characters.`);
  }
  const plain = buildPlainRuruExport(items);
  const headerParams = defaultArgon2HeaderParams();
  const parsedParams = parseAndValidateArgon2Params(headerParams as unknown as Record<string, unknown>);
  const salt = randomBytes(VAULT_KEY_SIZE);
  const nonce = randomBytes(VAULT_NONCE_SIZE);
  const pwBytes = textEncoder.encode(passphrase);
  const exportKey = await deriveArgon2idKey(pwBytes, salt, parsedParams);
  const plaintext = textEncoder.encode(JSON.stringify(plain));
  const aad = textEncoder.encode(EXPORT_AAD_LABEL);
  try {
    const ciphertext = encryptXChaCha20Poly1305(exportKey, nonce, plaintext, aad);
    return {
      format: 'ruru-vault-export',
      version: 1,
      encrypted: true,
      exported_at: plain.exported_at,
      kdf: {
        ...headerParams,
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
  const params = parseAndValidateArgon2Params(exportDoc.kdf as unknown as Record<string, unknown>);
  const salt = base64ToBytes(exportDoc.kdf.salt_b64);
  const nonce = base64ToBytes(exportDoc.nonce_b64);
  const ciphertext = base64ToBytes(exportDoc.ciphertext_b64);
  const pwBytes = textEncoder.encode(passphrase);
  const exportKey = await deriveArgon2idKey(pwBytes, salt, params);
  const aad = textEncoder.encode(EXPORT_AAD_LABEL);
  try {
    const plaintext = decryptXChaCha20Poly1305(exportKey, nonce, ciphertext, aad);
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
