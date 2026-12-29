import type {
  ServerConfig,
  AuthTokens,
  PersonalVaultHeader,
  ClientVaultHeader,
  VaultItem,
  SyncRequest,
  SyncResponse,
} from '../types/vault';

const API_VERSION = 'v1';
const SESSION_STORAGE_KEY = 'ruru_session';
const VAULT_CACHE_PREFIX = 'ruru_vault_';

export interface ApiError extends Error {
  status?: number;
  code?: string;
}

export async function apiRequest<T>(
  config: ServerConfig,
  tokens: AuthTokens | null,
  method: string,
  path: string,
  body?: unknown
): Promise<T> {
  const url = `${config.server_address.replace(/\/+$/, '')}/api/${API_VERSION}${path}`;

  const headers: Record<string, string> = {
    Accept: 'application/json',
    'Content-Type': 'application/json',
    'X-Ruru-Request': '1',
  };

  if (tokens) {
    headers['Authorization'] = `Bearer ${tokens.access_token}`;
    if (method !== 'GET' && method !== 'HEAD' && tokens.csrf_token) {
      headers['X-Ruru-CSRF'] = tokens.csrf_token;
    }
  }

  const response = await fetch(url, {
    method,
    headers,
    credentials: 'include',
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });

  const rotatedCsrf = response.headers.get('X-Ruru-CSRF');
  if (rotatedCsrf && tokens) {
    tokens.csrf_token = rotatedCsrf;
    await saveSession(config, tokens);
  }

  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const errBody = await response.json();
      if (errBody.error) message = errBody.error;
    } catch {
      // Ignore JSON parse errors
    }
    const error = new Error(message) as ApiError;
    error.status = response.status;
    throw error;
  }

  if (response.status === 204) {
    return undefined as T;
  }

  return response.json();
}

async function getSessionStorage(): Promise<chrome.storage.SessionStorageArea> {
  if (chrome.storage.session) {
    return chrome.storage.session;
  }
  // Fallback for test environments where session storage is not available
  return chrome.storage.local;
}

export async function saveSession(config: ServerConfig, tokens: AuthTokens): Promise<void> {
  const data = JSON.stringify({ config, tokens });
  const storage = await getSessionStorage();
  await storage.set({ [SESSION_STORAGE_KEY]: data });
}

export async function loadSession(): Promise<{ config: ServerConfig; tokens: AuthTokens } | null> {
  const storage = await getSessionStorage();
  const result = await storage.get(SESSION_STORAGE_KEY);
  if (!result[SESSION_STORAGE_KEY]) return null;
  try {
    return JSON.parse(result[SESSION_STORAGE_KEY]);
  } catch {
    return null;
  }
}

export async function clearSession(): Promise<void> {
  const storage = await getSessionStorage();
  await storage.remove(SESSION_STORAGE_KEY);
}

export async function loginWithPassword(
  config: ServerConfig,
  email: string,
  password: string,
  totpCode?: string
): Promise<AuthTokens> {
  const url = `${config.server_address.replace(/\/+$/, '')}/api/${API_VERSION}/auth/login/password-totp`;
  const response = await fetch(url, {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'X-Ruru-Request': '1',
    },
    credentials: 'include',
    body: JSON.stringify({ email, password, totp_code: totpCode }),
  });

  if (!response.ok) {
    let message = `Login failed (${response.status})`;
    try {
      const errBody = await response.json();
      if (errBody.error) message = errBody.error;
    } catch {
      // Ignore JSON parse errors
    }
    throw new Error(message);
  }

  const data = await response.json();
  return {
    access_token: data.session_id,
    refresh_token: '',
    expires_at: Date.now() + 24 * 60 * 60 * 1000,
    csrf_token: data.csrf_token,
  };
}

export async function beginSSOLogin(
  config: ServerConfig
): Promise<{ challenge_id: string; challenge: string }> {
  return apiRequest(config, null, 'POST', '/auth/login/begin', {});
}

export async function completeSSOLogin(
  config: ServerConfig,
  payload: Record<string, unknown>
): Promise<AuthTokens> {
  const data = await apiRequest<{ session_id: string; expires_at: string; csrf_token: string }>(
    config,
    null,
    'POST',
    '/auth/login/complete',
    payload
  );
  return {
    access_token: data.session_id,
    refresh_token: '',
    expires_at: new Date(data.expires_at).getTime(),
    csrf_token: data.csrf_token,
  };
}

export async function getVaultHeaders(
  config: ServerConfig,
  tokens: AuthTokens
): Promise<{ personal: PersonalVaultHeader[]; client: ClientVaultHeader[] }> {
  return apiRequest(config, tokens, 'GET', '/vault/headers');
}

export async function createPersonalVaultHeader(
  config: ServerConfig,
  tokens: AuthTokens,
  payload: {
    device_key_id: string;
    argon2_params: Record<string, unknown>;
    master_key_salt: number[];
    recovery_salt: number[];
    vek_nonce: number[];
    wrapped_vek: number[];
    recovery_wrapped_vek?: number[];
    wrapped_x25519_privkey?: number[];
    x25519_wrap_nonce?: number[];
  }
): Promise<PersonalVaultHeader> {
  return apiRequest(config, tokens, 'POST', '/vault/personal', payload);
}

export async function createClientVaultHeader(
  config: ServerConfig,
  tokens: AuthTokens,
  payload: {
    client_id: string;
    cvk_nonce: number[];
    wrapped_cvk: number[];
    wrapped_cvks: string;
  }
): Promise<ClientVaultHeader> {
  return apiRequest(config, tokens, 'POST', '/vault/client', payload);
}

export async function getPersonalVaultHeader(
  config: ServerConfig,
  tokens: AuthTokens,
  vaultHeaderId: string
): Promise<PersonalVaultHeader> {
  return apiRequest(config, tokens, 'GET', `/vault/personal/${encodeURIComponent(vaultHeaderId)}`);
}

export async function getClientVaultHeader(
  config: ServerConfig,
  tokens: AuthTokens,
  vaultHeaderId: string
): Promise<ClientVaultHeader> {
  return apiRequest(config, tokens, 'GET', `/vault/client/${encodeURIComponent(vaultHeaderId)}`);
}

export async function getVaultItems(
  config: ServerConfig,
  tokens: AuthTokens,
  vaultHeaderId: string,
  vaultType: 'personal' | 'client'
): Promise<{ items: VaultItem[] }> {
  return apiRequest(
    config,
    tokens,
    'GET',
    `/vault/items?vault_header_id=${encodeURIComponent(vaultHeaderId)}&vault_type=${vaultType}`
  );
}

export async function syncVault(
  config: ServerConfig,
  tokens: AuthTokens,
  request: SyncRequest
): Promise<SyncResponse> {
  return apiRequest(config, tokens, 'POST', '/vault/sync', request);
}

export async function auditRecoveryUse(
  config: ServerConfig,
  tokens: AuthTokens,
  vaultHeaderId: string,
  vaultType: 'personal' | 'client'
): Promise<void> {
  await apiRequest(config, tokens, 'POST', '/vault/recovery/audit', {
    vault_header_id: vaultHeaderId,
    vault_type: vaultType,
  });
}

export async function rotatePersonalVaultKeys(
  config: ServerConfig,
  tokens: AuthTokens,
  request: {
    vault_header_id: string;
    vault_type: 'personal';
    new_master_key_salt: number[];
    new_recovery_salt: number[];
    new_vek_nonce: number[];
    new_wrapped_vek: number[];
    new_recovery_wrapped_vek?: number[];
    new_wrapped_x25519_privkey?: number[];
    new_x25519_wrap_nonce?: number[];
    new_x25519_pubkey: number[];
    reencrypted_items: VaultItem[];
  }
): Promise<SyncResponse> {
  return apiRequest(config, tokens, 'POST', '/vault/rotate', request);
}

export async function rotateClientVaultCVK(
  config: ServerConfig,
  tokens: AuthTokens,
  request: {
    client_vault_id: string;
    new_cvk_nonce: number[];
    new_wrapped_cvk: number[];
    new_wrapped_cvks: string;
    reencrypted_items: VaultItem[];
  }
): Promise<{
  client_vault_header: ClientVaultHeader;
  items: VaultItem[];
  server_version: number;
}> {
  return apiRequest(config, tokens, 'POST', '/vault/client/cvk-rotate', request);
}

export async function cacheVaultItems(vaultHeaderId: string, items: VaultItem[]): Promise<void> {
  const key = `${VAULT_CACHE_PREFIX}${vaultHeaderId}`;
  await chrome.storage.local.set({ [key]: JSON.stringify(items) });
}

export async function getCachedVaultItems(vaultHeaderId: string): Promise<VaultItem[] | null> {
  const key = `${VAULT_CACHE_PREFIX}${vaultHeaderId}`;
  const result = await chrome.storage.local.get(key);
  if (!result[key]) return null;
  try {
    return JSON.parse(result[key]);
  } catch {
    return null;
  }
}

export async function cacheVaultHeader(
  header: PersonalVaultHeader | ClientVaultHeader
): Promise<void> {
  const key = `${VAULT_CACHE_PREFIX}header_${header.id}`;
  await chrome.storage.local.set({ [key]: JSON.stringify(header) });
}

export async function getCachedVaultHeader(
  vaultHeaderId: string
): Promise<PersonalVaultHeader | ClientVaultHeader | null> {
  const key = `${VAULT_CACHE_PREFIX}header_${vaultHeaderId}`;
  const result = await chrome.storage.local.get(key);
  if (!result[key]) return null;
  try {
    return JSON.parse(result[key]);
  } catch {
    return null;
  }
}

export async function getDeviceKey(deviceKeyId: string): Promise<Uint8Array | null> {
  const result = await chrome.storage.local.get(`ruru_device_key_${deviceKeyId}`);
  const keyData = result[`ruru_device_key_${deviceKeyId}`];
  if (!keyData) return null;
  try {
    return new Uint8Array(JSON.parse(keyData));
  } catch {
    return null;
  }
}

export async function saveDeviceKey(deviceKeyId: string, key: Uint8Array): Promise<void> {
  await chrome.storage.local.set({
    [`ruru_device_key_${deviceKeyId}`]: JSON.stringify(Array.from(key)),
  });
}

export async function getAutoLockTimeout(): Promise<number> {
  const result = await chrome.storage.local.get('ruru_auto_lock_minutes');
  return result.ruru_auto_lock_minutes ?? 15;
}

export async function setAutoLockTimeout(minutes: number): Promise<void> {
  await chrome.storage.local.set({ ruru_auto_lock_minutes: minutes });
}

export async function getLastActivity(): Promise<number> {
  const result = await chrome.storage.local.get('ruru_last_activity');
  return result.ruru_last_activity ?? Date.now();
}

export async function updateLastActivity(): Promise<void> {
  await chrome.storage.local.set({ ruru_last_activity: Date.now() });
}

export async function isVaultLocked(): Promise<boolean> {
  const result = await chrome.storage.local.get('ruru_vault_locked');
  return result.ruru_vault_locked ?? true;
}

export async function setVaultLocked(locked: boolean): Promise<void> {
  await chrome.storage.local.set({ ruru_vault_locked: locked });
}

export async function getCurrentVaultHeaderId(): Promise<string | null> {
  const result = await chrome.storage.local.get('ruru_current_vault_header_id');
  return result.ruru_current_vault_header_id ?? null;
}

export async function setCurrentVaultHeaderId(id: string | null): Promise<void> {
  if (id) {
    await chrome.storage.local.set({ ruru_current_vault_header_id: id });
  } else {
    await chrome.storage.local.remove('ruru_current_vault_header_id');
  }
}

export async function getCurrentVaultType(): Promise<'personal' | 'client' | null> {
  const result = await chrome.storage.local.get('ruru_current_vault_type');
  return result.ruru_current_vault_type ?? null;
}

export async function setCurrentVaultType(type: 'personal' | 'client' | null): Promise<void> {
  if (type) {
    await chrome.storage.local.set({ ruru_current_vault_type: type });
  } else {
    await chrome.storage.local.remove('ruru_current_vault_type');
  }
}
