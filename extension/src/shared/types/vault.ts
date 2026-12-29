export interface Argon2Params {
  algorithm: string;
  memory: number;
  iterations: number;
  parallelism: number;
  salt_len: number;
  key_len: number;
}

export const DEFAULT_ARGON2_PARAMS: Argon2Params = {
  algorithm: 'argon2id',
  memory: 64 * 1024 * 1024,
  iterations: 3,
  parallelism: 4,
  salt_len: 32,
  key_len: 32,
};

export const CRYPTO_CONSTANTS = {
  ARGON2_KEYLEN: 32,
  ARGON2_SALT_SIZE: 16,
  DEVICE_KEY_SIZE: 32,
  RECOVERY_KEY_SIZE: 32,
  MASTER_KEY_SALT_SIZE: 32,
  RECOVERY_SALT_SIZE: 32,
  XCHACHA_NONCE_SIZE: 24,
  XCHACHA_KEY_SIZE: 32,
  XCHACHA_OVERHEAD: 16,
  X25519_KEY_SIZE: 32,
} as const;

export type ItemType = 'password' | 'note' | 'card' | 'identity' | 'totp';

export interface CardData {
  number: string;
  expiry: string;
  cvv: string;
  name: string;
}

export interface IdentityData {
  name: string;
  email: string;
  phone: string;
  address: string;
}

export interface ItemData {
  title: string;
  username?: string;
  password?: string;
  url?: string;
  totp_secret?: string;
  notes?: string;
  card?: CardData;
  identity?: IdentityData;
  custom_fields?: Record<string, string>;
}

export interface PersonalVaultHeader {
  id: string;
  version: number;
  user_id: string;
  tenant_id: string;
  device_key_id: string;
  argon2_params: Argon2Params;
  master_key_salt: Uint8Array;
  recovery_salt: Uint8Array;
  vek_nonce: Uint8Array;
  wrapped_vek: Uint8Array;
  recovery_wrapped_vek?: Uint8Array;
  wrapped_x25519_privkey?: Uint8Array;
  x25519_wrap_nonce?: Uint8Array;
  sync_version: number;
  item_count: number;
  created_at: number;
  updated_at: number;
}

export interface ClientVaultHeader {
  id: string;
  version: number;
  tenant_id: string;
  client_id: string;
  cvk_nonce: Uint8Array;
  wrapped_cvk: Uint8Array;
  wrapped_cvks: Record<string, { wrapped_cvk: Uint8Array; nonce: Uint8Array }>;
  sync_version: number;
  created_at: number;
  updated_at: number;
}

export interface VaultItem {
  id: string;
  vault_header_id: string;
  tenant_id: string;
  client_id: string;
  type: ItemType;
  ciphertext: Uint8Array;
  nonce: Uint8Array;
  wrapped_key: Uint8Array;
  aad_version: number;
  sync_version: number;
  deleted_at?: number;
  created_at: number;
  updated_at: number;
}

export interface DecryptedItem {
  id: string;
  type: ItemType;
  title: string;
  username?: string;
  password?: string;
  url?: string;
  totp_secret?: string;
  notes?: string;
  card?: CardData;
  identity?: IdentityData;
  custom_fields?: Record<string, string>;
  created_at: number;
  updated_at: number;
}

export interface VaultSession {
  vault_header: PersonalVaultHeader | ClientVaultHeader;
  vault_type: 'personal' | 'client';
  wrapping_key: Uint8Array;
  items: Map<string, VaultItem>;
  locked: boolean;
  last_access: number;
}

export type VaultType = 'personal' | 'client';

export interface ServerConfig {
  server_address: string;
  client_id?: string;
}

export interface AuthTokens {
  access_token: string;
  refresh_token: string;
  expires_at: number;
  csrf_token: string;
}

export interface SyncRequest {
  vault_header_id: string;
  vault_type: VaultType;
  since_version: number;
  items?: VaultItem[];
  personal_header?: PersonalVaultHeader;
  client_header?: ClientVaultHeader;
}

export interface SyncResponse {
  items: VaultItem[];
  personal_header?: PersonalVaultHeader;
  client_header?: ClientVaultHeader;
  server_version: number;
}
