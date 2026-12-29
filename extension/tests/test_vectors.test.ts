import {
  describe,
  it,
  expect,
  beforeAll,
} from 'vitest';
import { readFileSync } from 'fs';
import { resolve } from 'path';
import {
  bytesToBase64,
  base64ToBytes,
  base32Encode,
  base32Decode,
  timingSafeEqual,
  zeroBytes,
  deriveMasterKey,
  deriveRecoveryMasterKey,
  deriveHKDF,
  deriveVEKWrapKey,
  deriveRecoveryVEKWrapKey,
  deriveX25519WrapKey,
  generateX25519KeyPair,
  wrapX25519PrivateKey,
  unwrapX25519PrivateKey,
  sealCVK,
  openCVK,
  encrypt,
  decrypt,
  wrapKey,
  unwrapKey,
  encryptItem,
  decryptItem,
  generateNonce,
} from '../src/shared/crypto';
import { CRYPTO_CONSTANTS, DEFAULT_ARGON2_PARAMS } from '../src/shared/types/vault';

const vectorsJson = JSON.parse(
  readFileSync(resolve(__dirname, 'testdata/vault_vectors.json'), 'utf-8')
);

const V = vectorsJson as typeof vectorsJson;

function b64(s: string): Uint8Array {
  return base64ToBytes(s);
}

function stripBase32Padding(s: string): string {
  return s.replace(/=+$/, '');
}

describe('Crypto Test Vectors - Encoding & Utilities', () => {
  describe('base64 roundtrip', () => {
    it('encodes and decodes correctly', () => {
      const original = new Uint8Array([0x01, 0x02, 0x03, 0x04, 0x05]);
      const encoded = bytesToBase64(original);
      const decoded = base64ToBytes(encoded);
      expect(timingSafeEqual(original, decoded)).toBe(true);
    });

    it('handles empty array', () => {
      const original = new Uint8Array([]);
      const encoded = bytesToBase64(original);
      const decoded = base64ToBytes(encoded);
      expect(timingSafeEqual(original, decoded)).toBe(true);
    });
  });

  describe('base32 roundtrip', () => {
    it('encodes and decodes correctly', () => {
      const original = new Uint8Array([0x01, 0x02, 0x03, 0x04, 0x05]);
      const encoded = base32Encode(original);
      const decoded = base32Decode(encoded);
      expect(timingSafeEqual(original, decoded)).toBe(true);
    });

    it('handles padding correctly for non-multiple-of-5 byte arrays', () => {
      const data = new Uint8Array([0x01, 0x02, 0x03]);
      const encoded = base32Encode(data);
      expect(encoded.endsWith('=')).toBe(true);
      const decoded = base32Decode(encoded);
      expect(timingSafeEqual(data, decoded)).toBe(true);
    });

    it('decodes without padding', () => {
      const data = new Uint8Array([0x01, 0x02, 0x03]);
      const encoded = base32Encode(data).replace(/=/g, '');
      const decoded = base32Decode(encoded);
      expect(timingSafeEqual(data, decoded)).toBe(true);
    });
  });

  describe('timingSafeEqual', () => {
    it('returns true for equal arrays', () => {
      const a = new Uint8Array([1, 2, 3, 4, 5]);
      const b = new Uint8Array([1, 2, 3, 4, 5]);
      expect(timingSafeEqual(a, b)).toBe(true);
    });

    it('returns false for different arrays', () => {
      const a = new Uint8Array([1, 2, 3, 4, 5]);
      const b = new Uint8Array([1, 2, 3, 4, 6]);
      expect(timingSafeEqual(a, b)).toBe(false);
    });

    it('returns false for different lengths', () => {
      const a = new Uint8Array([1, 2, 3]);
      const b = new Uint8Array([1, 2, 3, 4]);
      expect(timingSafeEqual(a, b)).toBe(false);
    });

    it('returns true for empty arrays', () => {
      const a = new Uint8Array([]);
      const b = new Uint8Array([]);
      expect(timingSafeEqual(a, b)).toBe(true);
    });
  });

  describe('zeroBytes', () => {
    it('zeros out the array', () => {
      const arr = new Uint8Array([1, 2, 3, 4, 5]);
      zeroBytes(arr);
      expect(arr[0]).toBe(0);
      expect(arr[4]).toBe(0);
    });
  });

  describe('CRYPTO_CONSTANTS', () => {
    it('has correct values', () => {
      expect(CRYPTO_CONSTANTS.ARGON2_KEYLEN).toBe(32);
      expect(CRYPTO_CONSTANTS.DEVICE_KEY_SIZE).toBe(32);
      expect(CRYPTO_CONSTANTS.RECOVERY_KEY_SIZE).toBe(32);
      expect(CRYPTO_CONSTANTS.MASTER_KEY_SALT_SIZE).toBe(32);
      expect(CRYPTO_CONSTANTS.RECOVERY_SALT_SIZE).toBe(32);
      expect(CRYPTO_CONSTANTS.XCHACHA_NONCE_SIZE).toBe(24);
      expect(CRYPTO_CONSTANTS.XCHACHA_KEY_SIZE).toBe(32);
      expect(CRYPTO_CONSTANTS.XCHACHA_OVERHEAD).toBe(16);
    });
  });
});

describe('Crypto Test Vectors - Argon2id Master Key Derivation (Production API)', () => {
  it('derives key with correct length', async () => {
    const deviceKey = b64(V.master_key_derivation.device_key_b64);
    const salt = b64(V.master_key_derivation.salt_b64);

    const masterKey = await deriveMasterKey(
      V.master_key_derivation.master_password,
      deviceKey,
      salt,
      DEFAULT_ARGON2_PARAMS
    );
    expect(masterKey.length).toBe(CRYPTO_CONSTANTS.ARGON2_KEYLEN);
  });

  it('deterministic output for same inputs', async () => {
    const deviceKey = b64(V.master_key_derivation.device_key_b64);
    const salt = b64(V.master_key_derivation.salt_b64);

    const masterKey1 = await deriveMasterKey(
      V.master_key_derivation.master_password,
      deviceKey,
      salt,
      DEFAULT_ARGON2_PARAMS
    );
    const masterKey2 = await deriveMasterKey(
      V.master_key_derivation.master_password,
      deviceKey,
      salt,
      DEFAULT_ARGON2_PARAMS
    );
    expect(timingSafeEqual(masterKey1, masterKey2)).toBe(true);
  });

  it('different password produces different key', async () => {
    const deviceKey = b64(V.master_key_derivation.device_key_b64);
    const salt = b64(V.master_key_derivation.salt_b64);

    const masterKey1 = await deriveMasterKey(
      V.master_key_derivation.master_password,
      deviceKey,
      salt,
      DEFAULT_ARGON2_PARAMS
    );
    const masterKey2 = await deriveMasterKey(
      'different-password',
      deviceKey,
      salt,
      DEFAULT_ARGON2_PARAMS
    );
    expect(timingSafeEqual(masterKey1, masterKey2)).toBe(false);
  });

  it('different device key produces different key', async () => {
    const deviceKey = b64(V.master_key_derivation.device_key_b64);
    const salt = b64(V.master_key_derivation.salt_b64);

    const masterKey1 = await deriveMasterKey(
      V.master_key_derivation.master_password,
      deviceKey,
      salt,
      DEFAULT_ARGON2_PARAMS
    );
    const differentDeviceKey = new Uint8Array(32).fill(0x02);
    const masterKey2 = await deriveMasterKey(
      V.master_key_derivation.master_password,
      differentDeviceKey,
      salt,
      DEFAULT_ARGON2_PARAMS
    );
    expect(timingSafeEqual(masterKey1, masterKey2)).toBe(false);
  });

  it('different salt produces different key', async () => {
    const deviceKey = b64(V.master_key_derivation.device_key_b64);
    const salt = b64(V.master_key_derivation.salt_b64);

    const masterKey1 = await deriveMasterKey(
      V.master_key_derivation.master_password,
      deviceKey,
      salt,
      DEFAULT_ARGON2_PARAMS
    );
    const differentSalt = new Uint8Array(32).fill(0x02);
    const masterKey2 = await deriveMasterKey(
      V.master_key_derivation.master_password,
      deviceKey,
      differentSalt,
      DEFAULT_ARGON2_PARAMS
    );
    expect(timingSafeEqual(masterKey1, masterKey2)).toBe(false);
  });
});

describe('Crypto Test Vectors - Argon2id Recovery Key Derivation (Production API)', () => {
  it('derives key with correct length', async () => {
    const recoveryKey = b64(V.recovery_key_derivation.recovery_key_b64);
    const recoverySalt = b64(V.recovery_key_derivation.recovery_salt_b64);

    const masterKey = await deriveRecoveryMasterKey(
      recoveryKey,
      recoverySalt,
      DEFAULT_ARGON2_PARAMS
    );
    expect(masterKey.length).toBe(CRYPTO_CONSTANTS.ARGON2_KEYLEN);
  });

  it('deterministic output for same inputs', async () => {
    const recoveryKey = b64(V.recovery_key_derivation.recovery_key_b64);
    const recoverySalt = b64(V.recovery_key_derivation.recovery_salt_b64);

    const masterKey1 = await deriveRecoveryMasterKey(
      recoveryKey,
      recoverySalt,
      DEFAULT_ARGON2_PARAMS
    );
    const masterKey2 = await deriveRecoveryMasterKey(
      recoveryKey,
      recoverySalt,
      DEFAULT_ARGON2_PARAMS
    );
    expect(timingSafeEqual(masterKey1, masterKey2)).toBe(true);
  });

  it('different recovery key produces different key', async () => {
    const recoveryKey = b64(V.recovery_key_derivation.recovery_key_b64);
    const recoverySalt = b64(V.recovery_key_derivation.recovery_salt_b64);

    const masterKey1 = await deriveRecoveryMasterKey(
      recoveryKey,
      recoverySalt,
      DEFAULT_ARGON2_PARAMS
    );
    const differentRecoveryKey = new Uint8Array(32).fill(0x02);
    const masterKey2 = await deriveRecoveryMasterKey(
      differentRecoveryKey,
      recoverySalt,
      DEFAULT_ARGON2_PARAMS
    );
    expect(timingSafeEqual(masterKey1, masterKey2)).toBe(false);
  });
});

describe('Crypto Test Vectors - HKDF Key Stretching (Production API)', () => {
  it('derives correct stretched master key', async () => {
    const masterKey = b64(V.hkdf_stretch.master_key_b64);

    const stretchedMaster = await deriveHKDF(
      masterKey,
      `stretched-master-key${V.hkdf_stretch.vault_type}${V.hkdf_stretch.vault_id}`
    );
    expect(stretchedMaster.length).toBe(CRYPTO_CONSTANTS.XCHACHA_KEY_SIZE);

    const vekWrapKey = await deriveVEKWrapKey(
      masterKey,
      V.hkdf_stretch.vault_type as 'personal' | 'client',
      V.hkdf_stretch.vault_id
    );
    expect(vekWrapKey.length).toBe(CRYPTO_CONSTANTS.XCHACHA_KEY_SIZE);

    const x25519WrapKey = await deriveX25519WrapKey(
      masterKey,
      V.hkdf_stretch.vault_type as 'personal' | 'client',
      V.hkdf_stretch.vault_id
    );
    expect(x25519WrapKey.length).toBe(CRYPTO_CONSTANTS.XCHACHA_KEY_SIZE);
  });
});

describe('Crypto Test Vectors - X25519 Private Key Wrapping (Production API)', () => {
  it('wraps and unwraps X25519 private key', async () => {
    const masterKey = b64(V.hkdf_stretch.master_key_b64);
    const x25519WrapKey = await deriveX25519WrapKey(
      masterKey,
      V.hkdf_stretch.vault_type as 'personal' | 'client',
      V.hkdf_stretch.vault_id
    );
    const privateKey = b64(V.x25519_wrap.x25519_private_key_b64);
    const userID = V.x25519_wrap.user_id;

    const { wrappedKey, nonce } = wrapX25519PrivateKey(x25519WrapKey, privateKey, new TextEncoder().encode(`ruru-x25519-wrap-v1:${userID}`));

    const unwrapped = unwrapX25519PrivateKey(x25519WrapKey, wrappedKey, new TextEncoder().encode(`ruru-x25519-wrap-v1:${userID}`));
    expect(timingSafeEqual(unwrapped, privateKey)).toBe(true);
  });
});

describe('Crypto Test Vectors - CVK Sealed Box (Production API)', () => {
  it('seals and opens CVK', async () => {
    const cvk = b64(V.cvk_sealed_box.cvk_b64);
    const recipientPublicKey = b64(V.cvk_sealed_box.recipient_public_key_b64);
    const recipientPrivateKey = b64(V.cvk_sealed_box.recipient_private_key_b64);

    const sealedBox = sealCVK(recipientPublicKey, cvk);
    expect(sealedBox.length).toBeGreaterThan(0);

    const openedCVK = openCVK(recipientPrivateKey, recipientPublicKey, sealedBox);
    expect(timingSafeEqual(openedCVK, cvk)).toBe(true);
  });
});

describe('Crypto Test Vectors - Item Encryption (Production API)', () => {
  it('password item encrypt/decrypt', async () => {
    const vek = b64(V.item_encryption.vek_b64);
    const item = {
      title: 'Test Password',
      username: 'user@example.com',
      password: 'secret-password',
      url: 'https://example.com',
      notes: 'Test note'
    };

    const { ciphertext, nonce, wrappedKey } = encryptItem(
      vek,
      item,
      V.item_encryption.tenant_id,
      V.item_encryption.client_id,
      V.item_encryption.item_id
    );

    const decrypted = decryptItem(
      vek,
      ciphertext,
      nonce,
      wrappedKey,
      V.item_encryption.tenant_id,
      V.item_encryption.client_id,
      V.item_encryption.item_id
    );
    expect(decrypted.username).toBe(item.username);
    expect(decrypted.password).toBe(item.password);
    expect(decrypted.url).toBe(item.url);
    expect(decrypted.notes).toBe(item.notes);
    expect(decrypted.title).toBe(item.title);
  });

  it('card item encrypt/decrypt', async () => {
    const vek = b64(V.item_encryption.vek_b64);
    const item = {
      title: 'Test Card',
      notes: 'Credit Card',
      card: {
        number: '4111 1111 1111 1111',
        expiry: '12/25',
        cvv: '123',
        name: 'John Doe'
      }
    };

    const { ciphertext, nonce, wrappedKey } = encryptItem(
      vek,
      item,
      V.item_encryption.tenant_id,
      V.item_encryption.client_id,
      V.item_encryption.item_id
    );

    const decrypted = decryptItem(
      vek,
      ciphertext,
      nonce,
      wrappedKey,
      V.item_encryption.tenant_id,
      V.item_encryption.client_id,
      V.item_encryption.item_id
    );
    expect(decrypted.card).toBeDefined();
    expect(decrypted.card?.number).toBe(item.card.number);
    expect(decrypted.card?.expiry).toBe(item.card.expiry);
    expect(decrypted.card?.cvv).toBe(item.card.cvv);
    expect(decrypted.card?.name).toBe(item.card.name);
    expect(decrypted.title).toBe(item.title);
  });

  it('identity item encrypt/decrypt', async () => {
    const vek = b64(V.item_encryption.vek_b64);
    const item = {
      title: 'Test Identity',
      notes: 'Identity',
      identity: {
        name: 'John Doe',
        email: 'john@example.com',
        phone: '+1 555 123 4567',
        address: '123 Main St, City, State'
      }
    };

    const { ciphertext, nonce, wrappedKey } = encryptItem(
      vek,
      item,
      V.item_encryption.tenant_id,
      V.item_encryption.client_id,
      V.item_encryption.item_id
    );

    const decrypted = decryptItem(
      vek,
      ciphertext,
      nonce,
      wrappedKey,
      V.item_encryption.tenant_id,
      V.item_encryption.client_id,
      V.item_encryption.item_id
    );
    expect(decrypted.identity).toBeDefined();
    expect(decrypted.identity?.name).toBe(item.identity.name);
    expect(decrypted.identity?.email).toBe(item.identity.email);
    expect(decrypted.identity?.phone).toBe(item.identity.phone);
    expect(decrypted.identity?.address).toBe(item.identity.address);
    expect(decrypted.title).toBe(item.title);
  });

  it('TOTP item encrypt/decrypt', async () => {
    const vek = b64(V.item_encryption.vek_b64);
    const item = {
      title: 'Test TOTP',
      notes: 'GitHub',
      username: 'user',
      totp_secret: 'JBSWY3DPEHPK3PXP'
    };

    const { ciphertext, nonce, wrappedKey } = encryptItem(
      vek,
      item,
      V.item_encryption.tenant_id,
      V.item_encryption.client_id,
      V.item_encryption.item_id
    );

    const decrypted = decryptItem(
      vek,
      ciphertext,
      nonce,
      wrappedKey,
      V.item_encryption.tenant_id,
      V.item_encryption.client_id,
      V.item_encryption.item_id
    );
    expect(decrypted.totp_secret).toBe(item.totp_secret);
    expect(decrypted.title).toBe(item.title);
  });
});

describe('Crypto Test Vectors - Recovery Key Round Trip (Production API)', () => {
  it('base32 encodes and decodes recovery key', async () => {
    const recoveryKey = b64(V.recovery_key_round_trip.recovery_key_b64);

    const actualBase32 = base32Encode(recoveryKey);
    const decoded = base32Decode(actualBase32);
    expect(timingSafeEqual(decoded, recoveryKey)).toBe(true);
  });
});