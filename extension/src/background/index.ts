import type {
  PersonalVaultHeader,
  ClientVaultHeader,
  VaultItem,
  DecryptedItem,
  VaultSession,
  ServerConfig,
  ItemType,
  ItemData,
  SyncRequest,
} from '../shared/types/vault';
import {
  deriveMasterKey,
  deriveRecoveryMasterKey,
  deriveVEKWrapKey,
  deriveRecoveryVEKWrapKey,
  deriveX25519WrapKey,
  decryptItem,
  encryptItem,
  wrapKey,
  unwrapKey,
  generateDeviceKey,
  generateMasterKeySalt,
  generateRecoverySalt,
  generateNonce,
  generateRecoveryKey,
  generateX25519KeyPair,
  wrapX25519PrivateKey,
  unwrapX25519PrivateKey,
  sealCVK,
  base32Encode,
  base32Decode,
  zeroBytes,
  generateTOTP,
} from '../shared/crypto';
import { DEFAULT_ARGON2_PARAMS, CRYPTO_CONSTANTS } from '../shared/types/vault';
import { runWatchtowerCheck } from './watchtower';
import {
  saveSession,
  loadSession,
  clearSession,
  loginWithPassword,
  beginSSOLogin,
  completeSSOLogin,
  getVaultHeaders,
  createPersonalVaultHeader,
  createClientVaultHeader,
  getPersonalVaultHeader,
  getClientVaultHeader,
  getVaultItems,
  syncVault,
  auditRecoveryUse,
  rotatePersonalVaultKeys,
  cacheVaultItems,
  getCachedVaultItems,
  cacheVaultHeader,
  getDeviceKey,
  saveDeviceKey,
  getAutoLockTimeout,
  setAutoLockTimeout,
  getLastActivity,
  updateLastActivity,
  isVaultLocked,
  setVaultLocked,
  getCurrentVaultHeaderId,
  setCurrentVaultHeaderId,
  getCurrentVaultType,
  setCurrentVaultType,
} from '../shared/api/client';

interface BackgroundState {
  session: VaultSession | null;
  autoLockAlarmName: string;
}

const state: BackgroundState = {
  session: null,
  autoLockAlarmName: 'ruru_auto_lock',
};

async function initializeStorageAccess(): Promise<void> {
  try {
    await chrome.storage.session.setAccessLevel({
      accessLevel: 'TRUSTED_CONTEXTS',
    });
  } catch {
    // TRUSTED_CONTEXTS may not be available in all browser versions
  }
}

chrome.runtime.onInstalled.addListener(async () => {
  await initializeStorageAccess();
  await chrome.alarms.create(state.autoLockAlarmName, { periodInMinutes: 1 });
  await chrome.alarms.create('ruru_idle_check', { periodInMinutes: 0.5 });
});

chrome.runtime.onStartup.addListener(async () => {
  await initializeStorageAccess();
});

chrome.alarms.onAlarm.addListener(async alarm => {
  if (alarm.name === state.autoLockAlarmName) {
    await checkAutoLock();
  }
  if (alarm.name === 'ruru_idle_check') {
    await checkIdleLock();
  }
});

if (chrome.runtime.onSuspend) {
  chrome.runtime.onSuspend.addListener(async () => {
    await lockVault();
  });
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  handleMessage(message, sender)
    .then(sendResponse)
    .catch(err => {
      console.error('Message handler error:', err);
      sendResponse({ success: false, error: err.message });
    });
  return true;
});

export function isExtensionPage(sender: chrome.runtime.MessageSender): boolean {
  if (sender.tab) return false;
  if (!sender.url) return false;
  return sender.url.startsWith(chrome.runtime.getURL(''));
}

export function isValidSender(sender: chrome.runtime.MessageSender): boolean {
  return sender.id === chrome.runtime.id;
}

// Test-only exports for unit testing internal state
export const __testState = state;
export const __testLockVault = lockVault;
export const __testCheckAutoLock = checkAutoLock;
export const __testCheckIdleLock = checkIdleLock;
export const __testZeroBytes = zeroBytes;

export async function handleMessage(
  message: any,
  sender: chrome.runtime.MessageSender
): Promise<any> {
  if (!isValidSender(sender)) {
    return { success: false, error: 'Invalid sender' };
  }

  const fromExtensionPage = isExtensionPage(sender);

  switch (message.type) {
    case 'GET_STATUS':
      return getStatus();

    case 'LOGIN_PASSWORD':
      if (!fromExtensionPage) {
        return { success: false, error: 'LOGIN_PASSWORD only allowed from extension pages' };
      }
      return loginPassword(
        message.serverAddress,
        message.email,
        message.password,
        message.totpCode
      );

    case 'BEGIN_SSO_LOGIN':
      if (!fromExtensionPage) {
        return { success: false, error: 'BEGIN_SSO_LOGIN only allowed from extension pages' };
      }
      return beginSSO(message.serverAddress);

    case 'COMPLETE_SSO_LOGIN':
      if (!fromExtensionPage) {
        return { success: false, error: 'COMPLETE_SSO_LOGIN only allowed from extension pages' };
      }
      return completeSSO(message.serverAddress, message.payload);

    case 'LOGOUT':
      if (!fromExtensionPage) {
        return { success: false, error: 'LOGOUT only allowed from extension pages' };
      }
      return logout();

    case 'UNLOCK_VAULT':
      if (!fromExtensionPage) {
        return { success: false, error: 'UNLOCK_VAULT only allowed from extension pages' };
      }
      return unlockVault(message.masterPassword, message.vaultType, message.vaultHeaderId);

    case 'UNLOCK_WITH_RECOVERY_KEY':
      if (!fromExtensionPage) {
        return {
          success: false,
          error: 'UNLOCK_WITH_RECOVERY_KEY only allowed from extension pages',
        };
      }
      return unlockWithRecoveryKey(message.recoveryKey, message.vaultType, message.vaultHeaderId);

    case 'LOCK_VAULT':
      if (!fromExtensionPage) {
        return { success: false, error: 'LOCK_VAULT only allowed from extension pages' };
      }
      return lockVault();

    case 'GET_ITEMS':
      if (!fromExtensionPage) {
        return { success: false, error: 'GET_ITEMS only allowed from extension pages' };
      }
      return getItems(message.search, message.typeFilter);

    case 'GET_CREDENTIALS_FOR_ORIGIN':
      if (fromExtensionPage) {
        return {
          success: false,
          error: 'GET_CREDENTIALS_FOR_ORIGIN only allowed from content scripts',
        };
      }
      return getCredentialsForOrigin(sender);

    case 'SAVE_CREDENTIAL_FOR_ORIGIN':
      if (fromExtensionPage) {
        return {
          success: false,
          error: 'SAVE_CREDENTIAL_FOR_ORIGIN only allowed from content scripts',
        };
      }
      return saveCredentialForOrigin(sender, message.username, message.password, message.url);

    case 'ADD_ITEM':
      if (!fromExtensionPage) {
        return { success: false, error: 'ADD_ITEM only allowed from extension pages' };
      }
      if (!state.session || state.session.locked) {
        return { success: false, error: 'Vault not unlocked' };
      }
      return addItem(message.itemType, message.title, message.itemData);

    case 'UPDATE_ITEM':
      if (!fromExtensionPage) {
        return { success: false, error: 'UPDATE_ITEM only allowed from extension pages' };
      }
      return updateItem(message.itemId, message.title, message.itemData);

    case 'DELETE_ITEM':
      if (!fromExtensionPage) {
        return { success: false, error: 'DELETE_ITEM only allowed from extension pages' };
      }
      return deleteItem(message.itemId);

    case 'SYNC_VAULT':
      if (!fromExtensionPage) {
        return { success: false, error: 'SYNC_VAULT only allowed from extension pages' };
      }
      return syncVaultData(message.forceFull);

    case 'CHANGE_MASTER_PASSWORD':
      if (!fromExtensionPage) {
        return {
          success: false,
          error: 'CHANGE_MASTER_PASSWORD only allowed from extension pages',
        };
      }
      return changeMasterPassword(message.currentPassword, message.newPassword);

    case 'ROTATE_VAULT_KEYS':
      if (!fromExtensionPage) {
        return {
          success: false,
          error: 'ROTATE_VAULT_KEYS only allowed from extension pages',
        };
      }
      return rotateVaultKeys();

    case 'GET_VAULT_HEADERS':
      if (!fromExtensionPage) {
        return { success: false, error: 'GET_VAULT_HEADERS only allowed from extension pages' };
      }
      return getVaultHeadersList();

    case 'CREATE_PERSONAL_VAULT':
      if (!fromExtensionPage) {
        return { success: false, error: 'CREATE_PERSONAL_VAULT only allowed from extension pages' };
      }
      return createPersonalVault(message.masterPassword);

    case 'CREATE_CLIENT_VAULT':
      if (!fromExtensionPage) {
        return { success: false, error: 'CREATE_CLIENT_VAULT only allowed from extension pages' };
      }
      return createClientVault(message.masterPassword, message.clientId, message.memberUserIds);

    case 'ROTATE_CLIENT_VAULT_CVK_ON_REMOVAL':
      if (!fromExtensionPage) {
        return { success: false, error: 'ROTATE_CLIENT_VAULT_CVK_ON_REMOVAL only allowed from extension pages' };
      }
      if (!state.session || state.session.locked) {
        return { success: false, error: 'Vault not unlocked' };
      }
      return rotateClientVaultCVKOnMemberRemoval(message.removedUserId, message.masterPassword);

    case 'SET_AUTO_LOCK':
      if (!fromExtensionPage) {
        return { success: false, error: 'SET_AUTO_LOCK only allowed from extension pages' };
      }
      return setAutoLockTimeout(message.minutes);

    case 'GET_AUTO_LOCK':
      if (!fromExtensionPage) {
        return { success: false, error: 'GET_AUTO_LOCK only allowed from extension pages' };
      }
      return getAutoLockTimeout();

    case 'UPDATE_ACTIVITY':
      return updateLastActivity();

    case 'GET_TOTP':
      if (!fromExtensionPage) {
        return { success: false, error: 'GET_TOTP only allowed from extension pages' };
      }
      return getTOTPCode(message.secret);

    case 'GENERATE_PASSWORD':
      return generatePassword(message.options);

    case 'SECURE_SEND':
      if (!fromExtensionPage) {
        return { success: false, error: 'SECURE_SEND only allowed from extension pages' };
      }
      return createSecureSendLink(message.itemId, message.expiresHours);

    case 'WATCHTOWER_RUN':
      if (!fromExtensionPage) {
        return { success: false, error: 'WATCHTOWER_RUN only allowed from extension pages' };
      }
      if (!state.session || state.session.locked) {
        return { success: false, error: 'Vault not unlocked' };
      }
      return runWatchtower(message.onlineCheckEnabled);

    case 'WATCHTOWER_GET_SETTINGS':
      if (!fromExtensionPage) {
        return {
          success: false,
          error: 'WATCHTOWER_GET_SETTINGS only allowed from extension pages',
        };
      }
      return getWatchtowerSettings();

    case 'WATCHTOWER_SET_SETTINGS':
      if (!fromExtensionPage) {
        return {
          success: false,
          error: 'WATCHTOWER_SET_SETTINGS only allowed from extension pages',
        };
      }
      return setWatchtowerSettings(message.onlineCheckEnabled);

    default:
      return { success: false, error: 'Unknown message type' };
  }
}

function isLocalhostOrigin(origin: string): boolean {
  try {
    const url = new URL(origin);
    return url.hostname === 'localhost' || url.hostname === '127.0.0.1';
  } catch {
    return false;
  }
}

function originsMatchExactly(itemOrigin: string, pageOrigin: string): boolean {
  if (itemOrigin !== pageOrigin) return false;
  try {
    const itemUrl = new URL(itemOrigin);
    const pageUrl = new URL(pageOrigin);
    if (itemUrl.protocol !== pageUrl.protocol) return false;
    if (itemUrl.host !== pageUrl.host) return false;
    if (itemUrl.protocol === 'https:' && pageUrl.protocol === 'http:') return false;
    if (pageUrl.protocol === 'http:' && !isLocalhostOrigin(pageOrigin)) return false;
  } catch {
    return false;
  }
  return true;
}

async function getCredentialsForOrigin(sender: chrome.runtime.MessageSender): Promise<any> {
  if (!state.session || state.session.locked) {
    return { success: false, error: 'Vault not unlocked' };
  }

  await updateLastActivity();

  const origin = sender.origin || (sender.url ? new URL(sender.url).origin : null);
  if (!origin) {
    return { success: false, error: 'Could not determine origin' };
  }

  const items: { id: string; title: string; username?: string; password?: string; url?: string }[] =
    [];
  for (const item of state.session.items.values()) {
    if (item.deleted_at) continue;
    if (item.type !== 'password') continue;

    let data: ItemData;
    try {
      if (state.session.vault_type === 'personal') {
        const personalHeader = state.session.vault_header as PersonalVaultHeader;
        data = decryptItem(
          state.session.wrapping_key,
          item.ciphertext,
          item.nonce,
          item.wrapped_key,
          personalHeader.tenant_id,
          '',
          item.id
        );
      } else {
        const clientHeader = state.session.vault_header as ClientVaultHeader;
        data = decryptItem(
          state.session.wrapping_key,
          item.ciphertext,
          item.nonce,
          item.wrapped_key,
          clientHeader.tenant_id,
          clientHeader.client_id,
          item.id
        );
      }
    } catch {
      continue;
    }

    if (data.url) {
      try {
        const itemUrl = new URL(data.url);
        if (originsMatchExactly(itemUrl.origin, origin)) {
          items.push({
            id: item.id,
            title: data.title,
            username: data.username,
            password: data.password,
            url: data.url,
          });
        }
      } catch {
        // Skip items with invalid URLs
      }
    }
  }

  return { success: true, items };
}

async function saveCredentialForOrigin(
  sender: chrome.runtime.MessageSender,
  username: string,
  password: string,
  url?: string
): Promise<any> {
  if (!state.session || state.session.locked) {
    return { success: false, error: 'Vault not unlocked' };
  }

  await updateLastActivity();

  const origin = sender.origin || (sender.url ? new URL(sender.url).origin : null);
  if (!origin) {
    return { success: false, error: 'Could not determine origin' };
  }

  if (!username || !password) {
    return { success: false, error: 'Username and password are required' };
  }

  let itemUrl: string;
  if (url) {
    try {
      const parsed = new URL(url);
      if (parsed.origin !== origin) {
        return { success: false, error: 'URL origin does not match sender origin' };
      }
      itemUrl = url;
    } catch {
      return { success: false, error: 'Invalid URL provided' };
    }
  } else {
    itemUrl = sender.url || origin;
  }

  const title = origin;
  const itemData: ItemData = {
    title,
    username,
    password,
    url: itemUrl,
    notes: `Saved from ${origin} on ${new Date().toLocaleDateString()}`,
  };

  return addItem('password', title, itemData);
}

async function getStatus() {
  const locked = await isVaultLocked();
  const session = state.session;
  const vaultHeaderId = await getCurrentVaultHeaderId();
  const vaultType = await getCurrentVaultType();
  let itemCount = 0;

  if (session && !session.locked) {
    for (const item of session.items.values()) {
      if (!item.deleted_at) itemCount++;
    }
  }

  return {
    success: true,
    locked,
    vaultHeaderId,
    vaultType,
    itemCount,
    lastSyncAt: session?.last_access ?? null,
  };
}

async function loginPassword(
  serverAddress: string,
  email: string,
  password: string,
  totpCode?: string
) {
  try {
    const config: ServerConfig = { server_address: serverAddress };
    const tokens = await loginWithPassword(config, email, password, totpCode);
    await saveSession(config, tokens);

    const headers = await getVaultHeaders(config, tokens);
    const firstPersonalHeader = headers.personal[0];
    if (firstPersonalHeader) {
      await setCurrentVaultHeaderId(firstPersonalHeader.id);
      await setCurrentVaultType('personal');
    } else if (headers.client.length > 0) {
      await setCurrentVaultHeaderId(headers.client[0].id);
      await setCurrentVaultType('client');
    }

    return { success: true, vaultHeaders: headers };
  } catch (err) {
    return { success: false, error: err instanceof Error ? err.message : 'Login failed' };
  }
}

async function beginSSO(serverAddress: string) {
  try {
    const config: ServerConfig = { server_address: serverAddress };
    const result = await beginSSOLogin(config);
    return { success: true, challengeId: result.challenge_id, challenge: result.challenge };
  } catch (err) {
    return { success: false, error: err instanceof Error ? err.message : 'SSO login failed' };
  }
}

async function completeSSO(serverAddress: string, payload: Record<string, unknown>) {
  try {
    const config: ServerConfig = { server_address: serverAddress };
    const tokens = await completeSSOLogin(config, payload);
    await saveSession(config, tokens);

    const headers = await getVaultHeaders(config, tokens);
    const firstPersonalHeader = headers.personal[0];
    if (firstPersonalHeader) {
      await setCurrentVaultHeaderId(firstPersonalHeader.id);
      await setCurrentVaultType('personal');
    } else if (headers.client.length > 0) {
      await setCurrentVaultHeaderId(headers.client[0].id);
      await setCurrentVaultType('client');
    }

    return { success: true, vaultHeaders: headers };
  } catch (err) {
    return { success: false, error: err instanceof Error ? err.message : 'SSO completion failed' };
  }
}

async function logout() {
  await lockVault();
  await clearSession();
  state.session = null;
  return { success: true };
}

async function unlockVault(
  masterPassword: string,
  vaultType: 'personal' | 'client',
  vaultHeaderId: string
) {
  try {
    const sessionData = await loadSession();
    if (!sessionData) throw new Error('Not logged in');

    const { config, tokens } = sessionData;

    let vaultHeader: PersonalVaultHeader | ClientVaultHeader | null = null;
    if (vaultType === 'personal') {
      vaultHeader = await getPersonalVaultHeader(config, tokens, vaultHeaderId);
    } else {
      vaultHeader = await getClientVaultHeader(config, tokens, vaultHeaderId);
    }

    if (!vaultHeader) throw new Error('Vault not found');

    let wrappingKey: Uint8Array;

    if (vaultType === 'personal') {
      const personalHeader = vaultHeader as PersonalVaultHeader;
      const deviceKey = await getDeviceKey(personalHeader.device_key_id);
      if (!deviceKey) throw new Error('Device key not found. Please enroll this device first.');

      const masterKey = await deriveMasterKey(
        masterPassword,
        personalHeader.master_key_salt,
        personalHeader.argon2_params
      );

      try {
        const vekWrapKey = await deriveVEKWrapKey(
          masterKey,
          'personal',
          personalHeader.device_key_id
        );
        const aad = new TextEncoder().encode(`ruru-vault-vek-v1:${personalHeader.device_key_id}`);
        wrappingKey = unwrapKey(vekWrapKey, personalHeader.wrapped_vek, aad);
      } finally {
        zeroBytes(masterKey);
      }
    } else {
      const clientHeader = vaultHeader as ClientVaultHeader;
      const personalHeaders = await getVaultHeaders(config, tokens);
      const userPersonalHeader = personalHeaders.personal[0];
      if (!userPersonalHeader) throw new Error('Personal vault not found for client vault access');

      const deviceKey = await getDeviceKey(userPersonalHeader.device_key_id);
      if (!deviceKey) throw new Error('Device key not found');

      const masterKey = await deriveMasterKey(
        masterPassword,
        userPersonalHeader.master_key_salt,
        userPersonalHeader.argon2_params
      );

      try {
        const x25519WrapKey = await deriveX25519WrapKey(
          masterKey,
          'personal',
          userPersonalHeader.device_key_id
        );
        const aad = new TextEncoder().encode(
          `ruru-x25519-wrap-v1:${userPersonalHeader.device_key_id}`
        );
        const x25519PrivateKey = unwrapX25519PrivateKey(
          x25519WrapKey,
          userPersonalHeader.wrapped_x25519_privkey!,
          aad
        );

        try {
          const x25519PubKey = sodium.crypto_scalarmult_base(x25519PrivateKey);
          const sealedBoxEntry = JSON.parse(new TextDecoder().decode(clientHeader.wrapped_cvks))[
            userPersonalHeader.user_id
          ];
          const sealedBox = new Uint8Array(sealedBoxEntry.wrapped_cvk);
          wrappingKey = openCVK(x25519PrivateKey, x25519PubKey, sealedBox);
        } finally {
          zeroBytes(x25519PrivateKey);
        }
      } finally {
        zeroBytes(masterKey);
      }
    }

    let items = await getCachedVaultItems(vaultHeader.id);
    if (!items) {
      const result = await getVaultItems(config, tokens, vaultHeader.id, vaultType);
      items = result.items;
      await cacheVaultItems(vaultHeader.id, items);
    }
    const vaultItems: VaultItem[] = items ?? [];

    const decryptedItems: DecryptedItem[] = [];
    const itemMap = new Map<string, VaultItem>();

    for (const item of vaultItems) {
      if (item.deleted_at) continue;
      try {
        let data: ItemData;
        if (vaultType === 'personal') {
          const personalHeader = vaultHeader as PersonalVaultHeader;
          data = decryptItem(
            wrappingKey,
            item.ciphertext,
            item.nonce,
            item.wrapped_key,
            personalHeader.tenant_id,
            '',
            item.id
          );
        } else {
          const clientHeader = vaultHeader as ClientVaultHeader;
          data = decryptItem(
            wrappingKey,
            item.ciphertext,
            item.nonce,
            item.wrapped_key,
            clientHeader.tenant_id,
            clientHeader.client_id,
            item.id
          );
        }
        decryptedItems.push({
          id: item.id,
          type: item.type,
          title: data.title,
          username: data.username,
          password: data.password,
          url: data.url,
          totp_secret: data.totp_secret,
          notes: data.notes,
          card: data.card,
          identity: data.identity,
          custom_fields: data.custom_fields,
          created_at: item.created_at,
          updated_at: item.updated_at,
        });
        itemMap.set(item.id, item);
      } catch {
        // Skip items that can't be decrypted
      }
    }

    state.session = {
      vault_header: vaultHeader,
      vault_type: vaultType,
      wrapping_key: wrappingKey,
      items: itemMap,
      locked: false,
      last_access: Date.now(),
    };

    await setVaultLocked(false);
    await setCurrentVaultHeaderId(vaultHeader.id);
    await setCurrentVaultType(vaultType);
    await updateLastActivity();

    return { success: true, vaultHeaderId: vaultHeader.id, vaultType, items: decryptedItems };
  } catch (err) {
    return { success: false, error: err instanceof Error ? err.message : 'Unlock failed' };
  }
}

async function unlockWithRecoveryKey(
  recoveryKeyStr: string,
  vaultType: 'personal' | 'client',
  vaultHeaderId: string
) {
  try {
    const sessionData = await loadSession();
    if (!sessionData) throw new Error('Not logged in');

    const { config, tokens } = sessionData;

    let vaultHeader: PersonalVaultHeader | ClientVaultHeader | null = null;
    if (vaultType === 'personal') {
      vaultHeader = await getPersonalVaultHeader(config, tokens, vaultHeaderId);
    } else {
      vaultHeader = await getClientVaultHeader(config, tokens, vaultHeaderId);
    }

    if (!vaultHeader) throw new Error('Vault not found');

    let wrappingKey: Uint8Array;

    if (vaultType === 'personal') {
      const personalHeader = vaultHeader as PersonalVaultHeader;
      if (
        !personalHeader.recovery_wrapped_vek ||
        personalHeader.recovery_wrapped_vek.length === 0
      ) {
        throw new Error('Recovery key not set up for this vault');
      }

      const deviceKey = await getDeviceKey(personalHeader.device_key_id);
      if (!deviceKey) throw new Error('Device key not found');

      const recoveryKey = base32Decode(recoveryKeyStr);
      if (recoveryKey.length !== CRYPTO_CONSTANTS.RECOVERY_KEY_SIZE) {
        throw new Error('Invalid recovery key format');
      }

      let recoveryMasterKey: Uint8Array;
      try {
        recoveryMasterKey = await deriveRecoveryMasterKey(
          recoveryKey,
          personalHeader.recovery_salt,
          personalHeader.argon2_params
        );
      } finally {
        zeroBytes(recoveryKey);
      }

      try {
        const recoveryVEKWrapKey = await deriveRecoveryVEKWrapKey(
          recoveryMasterKey,
          'personal',
          personalHeader.device_key_id
        );
        const aad = new TextEncoder().encode(`ruru-vault-vek-v1:${personalHeader.device_key_id}`);
        wrappingKey = unwrapKey(recoveryVEKWrapKey, personalHeader.recovery_wrapped_vek, aad);
      } finally {
        zeroBytes(recoveryMasterKey);
      }
    } else {
      // Recovery key not supported for client vaults directly
      throw new Error('Recovery unlock not supported for client vaults');
    }

    let items = await getCachedVaultItems(vaultHeader.id);
    if (!items) {
      const result = await getVaultItems(config, tokens, vaultHeader.id, vaultType);
      items = result.items;
      await cacheVaultItems(vaultHeader.id, items);
    }
    const vaultItems: VaultItem[] = items ?? [];

    const decryptedItems: DecryptedItem[] = [];
    const itemMap = new Map<string, VaultItem>();

    for (const item of vaultItems) {
      if (item.deleted_at) continue;
      try {
        let data: ItemData;
        if (vaultType === 'personal') {
          const personalHeader = vaultHeader as PersonalVaultHeader;
          data = decryptItem(
            wrappingKey,
            item.ciphertext,
            item.nonce,
            item.wrapped_key,
            personalHeader.tenant_id,
            '',
            item.id
          );
        } else {
          const clientHeader = vaultHeader as ClientVaultHeader;
          data = decryptItem(
            wrappingKey,
            item.ciphertext,
            item.nonce,
            item.wrapped_key,
            clientHeader.tenant_id,
            clientHeader.client_id,
            item.id
          );
        }
        decryptedItems.push({
          id: item.id,
          type: item.type,
          title: data.title,
          username: data.username,
          password: data.password,
          url: data.url,
          totp_secret: data.totp_secret,
          notes: data.notes,
          card: data.card,
          identity: data.identity,
          custom_fields: data.custom_fields,
          created_at: item.created_at,
          updated_at: item.updated_at,
        });
        itemMap.set(item.id, item);
      } catch {
        // Skip items that can't be decrypted
      }
    }

    state.session = {
      vault_header: vaultHeader,
      vault_type: vaultType,
      wrapping_key: wrappingKey,
      items: itemMap,
      locked: false,
      last_access: Date.now(),
    };

    await setVaultLocked(false);
    await setCurrentVaultHeaderId(vaultHeader.id);
    await setCurrentVaultType(vaultType);
    await updateLastActivity();

    if (vaultType === 'personal') {
      await auditRecoveryUse(config, tokens, vaultHeader.id, 'personal');
    }

    return { success: true, vaultHeaderId: vaultHeader.id, vaultType, items: decryptedItems };
  } catch (err) {
    return { success: false, error: err instanceof Error ? err.message : 'Recovery unlock failed' };
  }
}

async function lockVault() {
  if (state.session) {
    zeroBytes(state.session.wrapping_key);
    state.session.locked = true;
    state.session.wrapping_key = new Uint8Array(0);
    state.session = null;
  }
  await setVaultLocked(true);
  await setCurrentVaultHeaderId(null);
  await setCurrentVaultType(null);
  chrome.runtime.sendMessage({ type: 'VAULT_LOCKED' }).catch(() => {});
  return { success: true };
}

async function checkAutoLock() {
  if (!state.session || state.session.locked) return;

  const timeoutMinutes = await getAutoLockTimeout();
  const lastActivity = await getLastActivity();
  const elapsedMinutes = (Date.now() - lastActivity) / (1000 * 60);

  if (elapsedMinutes >= timeoutMinutes) {
    await lockVault();
  }
}

async function checkIdleLock() {
  if (!state.session || state.session.locked) return;

  const timeoutMinutes = await getAutoLockTimeout();
  const lastActivity = await getLastActivity();
  const elapsedMinutes = (Date.now() - lastActivity) / (1000 * 60);

  if (elapsedMinutes >= timeoutMinutes) {
    await lockVault();
    chrome.runtime.sendMessage({ type: 'VAULT_LOCKED' }).catch(() => {});
  }
}

async function getItems(search?: string, typeFilter?: string) {
  if (!state.session || state.session.locked) {
    return { success: false, error: 'Vault not unlocked' };
  }

  await updateLastActivity();

  const items: DecryptedItem[] = [];
  for (const item of state.session.items.values()) {
    if (item.deleted_at) continue;

    let data: ItemData;
    try {
      if (state.session.vault_type === 'personal') {
        const personalHeader = state.session.vault_header as PersonalVaultHeader;
        data = decryptItem(
          state.session.wrapping_key,
          item.ciphertext,
          item.nonce,
          item.wrapped_key,
          personalHeader.tenant_id,
          '',
          item.id
        );
      } else {
        const clientHeader = state.session.vault_header as ClientVaultHeader;
        data = decryptItem(
          state.session.wrapping_key,
          item.ciphertext,
          item.nonce,
          item.wrapped_key,
          clientHeader.tenant_id,
          clientHeader.client_id,
          item.id
        );
      }
    } catch {
      continue;
    }

    const decrypted: DecryptedItem = {
      id: item.id,
      type: item.type,
      title: data.title,
      username: data.username,
      password: data.password,
      url: data.url,
      totp_secret: data.totp_secret,
      notes: data.notes,
      card: data.card,
      identity: data.identity,
      custom_fields: data.custom_fields,
      created_at: item.created_at,
      updated_at: item.updated_at,
    };

    if (search) {
      const searchLower = search.toLowerCase();
      const matches =
        decrypted.title.toLowerCase().includes(searchLower) ||
        (decrypted.username?.toLowerCase().includes(searchLower) ?? false) ||
        (decrypted.url?.toLowerCase().includes(searchLower) ?? false) ||
        (decrypted.notes?.toLowerCase().includes(searchLower) ?? false);
      if (!matches) continue;
    }

    if (typeFilter && decrypted.type !== typeFilter) continue;

    items.push(decrypted);
  }

  return { success: true, items };
}

async function addItem(type: ItemType, title: string, itemData: ItemData) {
  if (!state.session || state.session.locked) {
    return { success: false, error: 'Vault not unlocked' };
  }

  await updateLastActivity();

  const itemId = crypto.randomUUID();
  const itemDataWithTitle: ItemData = { ...itemData, title };
  let ciphertext: Uint8Array;
  let nonce: Uint8Array;
  let wrappedKey: Uint8Array;

  if (state.session.vault_type === 'personal') {
    const personalHeader = state.session.vault_header as PersonalVaultHeader;
    const result = encryptItem(
      state.session.wrapping_key,
      itemDataWithTitle,
      personalHeader.tenant_id,
      '',
      itemId
    );
    ciphertext = result.ciphertext;
    nonce = result.nonce;
    wrappedKey = result.wrappedKey;
  } else {
    const clientHeader = state.session.vault_header as ClientVaultHeader;
    const result = encryptItem(
      state.session.wrapping_key,
      itemDataWithTitle,
      clientHeader.tenant_id,
      clientHeader.client_id,
      itemId
    );
    ciphertext = result.ciphertext;
    nonce = result.nonce;
    wrappedKey = result.wrappedKey;
  }

  const now = Date.now();
  const newItem: VaultItem = {
    id: itemId,
    vault_header_id: state.session.vault_header.id,
    tenant_id:
      state.session.vault_type === 'personal'
        ? (state.session.vault_header as PersonalVaultHeader).tenant_id
        : (state.session.vault_header as ClientVaultHeader).tenant_id,
    client_id:
      state.session.vault_type === 'personal'
        ? ''
        : (state.session.vault_header as ClientVaultHeader).client_id,
    type,
    ciphertext,
    nonce,
    wrapped_key: wrappedKey,
    aad_version: 2,
    sync_version: state.session.vault_header.sync_version + 1,
    created_at: now,
    updated_at: now,
  };

  state.session.items.set(itemId, newItem);
  state.session.vault_header.sync_version++;
  state.session.vault_header.updated_at = now;

  await cacheVaultItems(state.session.vault_header.id, Array.from(state.session.items.values()));
  await cacheVaultHeader(state.session.vault_header);

  let data: ItemData;
  if (state.session.vault_type === 'personal') {
    const personalHeader = state.session.vault_header as PersonalVaultHeader;
    data = decryptItem(
      state.session.wrapping_key,
      ciphertext,
      nonce,
      wrappedKey,
      personalHeader.tenant_id,
      '',
      itemId
    );
  } else {
    const clientHeader = state.session.vault_header as ClientVaultHeader;
    data = decryptItem(
      state.session.wrapping_key,
      ciphertext,
      nonce,
      wrappedKey,
      clientHeader.tenant_id,
      clientHeader.client_id,
      itemId
    );
  }

  return {
    success: true,
    item: {
      id: itemId,
      type,
      title,
      username: data.username,
      password: data.password,
      url: data.url,
      totp_secret: data.totp_secret,
      notes: data.notes,
      card: data.card,
      identity: data.identity,
      custom_fields: data.custom_fields,
      created_at: now,
      updated_at: now,
    },
  };
}

async function updateItem(itemId: string, title?: string, itemData?: ItemData) {
  if (!state.session || state.session.locked) {
    return { success: false, error: 'Vault not unlocked' };
  }

  const item = state.session.items.get(itemId);
  if (!item || item.deleted_at) {
    return { success: false, error: 'Item not found' };
  }

  await updateLastActivity();

  let currentData: ItemData;
  if (state.session.vault_type === 'personal') {
    const personalHeader = state.session.vault_header as PersonalVaultHeader;
    currentData = decryptItem(
      state.session.wrapping_key,
      item.ciphertext,
      item.nonce,
      item.wrapped_key,
      personalHeader.tenant_id,
      '',
      itemId
    );
  } else {
    const clientHeader = state.session.vault_header as ClientVaultHeader;
    currentData = decryptItem(
      state.session.wrapping_key,
      item.ciphertext,
      item.nonce,
      item.wrapped_key,
      clientHeader.tenant_id,
      clientHeader.client_id,
      itemId
    );
  }

  const newData: ItemData = { ...currentData };
  if (title) newData.title = title;
  if (itemData) {
    if (itemData.username !== undefined) newData.username = itemData.username;
    if (itemData.password !== undefined) newData.password = itemData.password;
    if (itemData.url !== undefined) newData.url = itemData.url;
    if (itemData.totp_secret !== undefined) newData.totp_secret = itemData.totp_secret;
    if (itemData.notes !== undefined) newData.notes = itemData.notes;
    if (itemData.card !== undefined) newData.card = itemData.card;
    if (itemData.identity !== undefined) newData.identity = itemData.identity;
    if (itemData.custom_fields !== undefined) newData.custom_fields = itemData.custom_fields;
  }

  let ciphertext: Uint8Array;
  let nonce: Uint8Array;
  let wrappedKey: Uint8Array;

  if (state.session.vault_type === 'personal') {
    const personalHeader = state.session.vault_header as PersonalVaultHeader;
    const result = encryptItem(
      state.session.wrapping_key,
      newData,
      personalHeader.tenant_id,
      '',
      itemId
    );
    ciphertext = result.ciphertext;
    nonce = result.nonce;
    wrappedKey = result.wrappedKey;
  } else {
    const clientHeader = state.session.vault_header as ClientVaultHeader;
    const result = encryptItem(
      state.session.wrapping_key,
      newData,
      clientHeader.tenant_id,
      clientHeader.client_id,
      itemId
    );
    ciphertext = result.ciphertext;
    nonce = result.nonce;
    wrappedKey = result.wrappedKey;
  }

  const now = Date.now();
  item.ciphertext = ciphertext;
  item.nonce = nonce;
  item.wrapped_key = wrappedKey;
  item.sync_version = state.session.vault_header.sync_version + 1;
  item.updated_at = now;

  state.session.vault_header.sync_version++;
  state.session.vault_header.updated_at = now;

  await cacheVaultItems(state.session.vault_header.id, Array.from(state.session.items.values()));
  await cacheVaultHeader(state.session.vault_header);

  return {
    success: true,
    item: {
      id: itemId,
      type: item.type,
      title: newData.title,
      username: newData.username,
      password: newData.password,
      url: newData.url,
      totp_secret: newData.totp_secret,
      notes: newData.notes,
      card: newData.card,
      identity: newData.identity,
      custom_fields: newData.custom_fields,
      created_at: item.created_at,
      updated_at: now,
    },
  };
}

async function deleteItem(itemId: string) {
  if (!state.session || state.session.locked) {
    return { success: false, error: 'Vault not unlocked' };
  }

  const item = state.session.items.get(itemId);
  if (!item || item.deleted_at) {
    return { success: false, error: 'Item not found' };
  }

  await updateLastActivity();

  const now = Date.now();
  item.deleted_at = now;
  item.sync_version = state.session.vault_header.sync_version + 1;
  item.updated_at = now;

  state.session.vault_header.sync_version++;
  state.session.vault_header.updated_at = now;

  await cacheVaultItems(state.session.vault_header.id, Array.from(state.session.items.values()));
  await cacheVaultHeader(state.session.vault_header);

  return { success: true, deleted: true };
}

async function syncVaultData(forceFull = false) {
  if (!state.session || state.session.locked) {
    return { success: false, error: 'Vault not unlocked' };
  }

  const sessionData = await loadSession();
  if (!sessionData) return { success: false, error: 'Not logged in' };

  const { config, tokens } = sessionData;
  const sinceVersion = forceFull ? 0 : state.session.vault_header.sync_version;

  const itemsToPush = Array.from(state.session.items.values()).filter(
    item => item.sync_version > sinceVersion
  );

  const request: SyncRequest = {
    vault_header_id: state.session.vault_header.id,
    vault_type: state.session.vault_type,
    since_version: sinceVersion,
    items: itemsToPush,
  };

  if (state.session.vault_type === 'personal') {
    request.personal_header = state.session.vault_header as PersonalVaultHeader;
  } else {
    request.client_header = state.session.vault_header as ClientVaultHeader;
  }

  try {
    const response = await syncVault(config, tokens, request);

    for (const pulledItem of response.items) {
      const localItem = state.session.items.get(pulledItem.id);
      if (!localItem) {
        state.session.items.set(pulledItem.id, pulledItem);
      } else if (pulledItem.sync_version > localItem.sync_version) {
        state.session.items.set(pulledItem.id, pulledItem);
      } else if (localItem.sync_version > pulledItem.sync_version) {
        // Local is newer, will be pushed next sync
      } else if (!itemsEqual(localItem, pulledItem)) {
        // Conflict - last writer wins (keep local)
      }
    }

    if (response.personal_header) {
      state.session.vault_header = response.personal_header;
    } else if (response.client_header) {
      state.session.vault_header = response.client_header;
    }
    state.session.vault_header.sync_version = response.server_version;

    await cacheVaultItems(state.session.vault_header.id, Array.from(state.session.items.values()));
    await cacheVaultHeader(state.session.vault_header);

    return { success: true, pushedCount: itemsToPush.length, pulledCount: response.items.length };
  } catch (err) {
    return { success: false, error: err instanceof Error ? err.message : 'Sync failed' };
  }
}

function itemsEqual(a: VaultItem, b: VaultItem): boolean {
  if (a.type !== b.type) return false;
  if (a.ciphertext.length !== b.ciphertext.length) return false;
  for (let i = 0; i < a.ciphertext.length; i++) {
    if (a.ciphertext[i] !== b.ciphertext[i]) return false;
  }
  return true;
}

async function changeMasterPassword(currentPassword: string, newPassword: string) {
  if (!state.session || state.session.locked || state.session.vault_type !== 'personal') {
    return { success: false, error: 'Personal vault not unlocked' };
  }

  const sessionData = await loadSession();
  if (!sessionData) return { success: false, error: 'Not logged in' };

  const { config, tokens } = sessionData;
  const personalHeader = state.session.vault_header as PersonalVaultHeader;
  const deviceKey = await getDeviceKey(personalHeader.device_key_id);
  if (!deviceKey) return { success: false, error: 'Device key not found' };

  const masterKey = await deriveMasterKey(
    currentPassword,
    personalHeader.master_key_salt,
    personalHeader.argon2_params
  );

  const deviceKeyId = personalHeader.device_key_id;
  const aad = new TextEncoder().encode(`ruru-vault-vek-v1:${deviceKeyId}`);
  let testVek: Uint8Array;
  try {
    const vekWrapKey = await deriveVEKWrapKey(masterKey, 'personal', deviceKeyId);
    testVek = unwrapKey(vekWrapKey, personalHeader.wrapped_vek, aad);
  } finally {
    zeroBytes(masterKey);
  }

  const newMasterKeySalt = generateMasterKeySalt();
  const newRecoverySalt = generateRecoverySalt();
  const newVEKNonce = generateNonce();
  const newVEK = generateDeviceKey();
  let newMasterKey: Uint8Array = new Uint8Array();
  let newVEKWrapKey: Uint8Array;
  let newWrappedVEK: Uint8Array;
  let newRecoveryWrappedVEK: Uint8Array | undefined;
  let newX25519WrapKey: Uint8Array;
  let newWrappedX25519PrivKey: Uint8Array | undefined;
  let newX25519WrapNonce: Uint8Array | undefined;
  let newX25519PubKey: Uint8Array;

  try {
    newMasterKey = await deriveMasterKey(
      newPassword,
      newMasterKeySalt,
      personalHeader.argon2_params
    );

    newVEKWrapKey = await deriveVEKWrapKey(newMasterKey, 'personal', deviceKeyId);
    newWrappedVEK = wrapKey(newVEKWrapKey, newVEK, aad);

    if (personalHeader.recovery_wrapped_vek && personalHeader.recovery_wrapped_vek.length > 0) {
      const recoveryMasterKey = await deriveRecoveryMasterKey(
        await deriveRecoveryMasterKey(
          base32Decode(''), // placeholder - recovery key not changed
          personalHeader.recovery_salt,
          personalHeader.argon2_params
        ),
        newRecoverySalt,
        personalHeader.argon2_params
      );
      // Note: recovery key rotation would require user to provide current recovery key
      // For now, keep existing recovery wrapped VEK
      newRecoveryWrappedVEK = personalHeader.recovery_wrapped_vek;
      zeroBytes(recoveryMasterKey);
    }

    const x25519Aad = new TextEncoder().encode(`ruru-x25519-wrap-v1:${deviceKeyId}`);
    newX25519WrapKey = await deriveX25519WrapKey(newMasterKey, 'personal', deviceKeyId);
    if (personalHeader.wrapped_x25519_privkey && personalHeader.x25519_wrap_nonce) {
      const oldX25519WrapKey = await deriveX25519WrapKey(
        await deriveMasterKey(
          currentPassword,
          personalHeader.master_key_salt,
          personalHeader.argon2_params
        ),
        'personal',
        deviceKeyId
      );
      const x25519PrivateKey = unwrapX25519PrivateKey(
        oldX25519WrapKey,
        personalHeader.wrapped_x25519_privkey,
        x25519Aad
      );
      const wrapped = wrapX25519PrivateKey(newX25519WrapKey, x25519PrivateKey, x25519Aad);
      newWrappedX25519PrivKey = wrapped.wrappedKey;
      newX25519WrapNonce = wrapped.nonce;
      zeroBytes(x25519PrivateKey);
      zeroBytes(oldX25519WrapKey);
    }

    // Generate new X25519 key pair for rotation
    const newX25519KeyPair = generateX25519KeyPair();
    newX25519PubKey = newX25519KeyPair.publicKey;
    const newWrappedX25519PrivKey2 = wrapX25519PrivateKey(
      newX25519WrapKey,
      newX25519KeyPair.privateKey,
      x25519Aad
    );
    newWrappedX25519PrivKey = newWrappedX25519PrivKey2.wrappedKey;
    newX25519WrapNonce = newWrappedX25519PrivKey2.nonce;
    zeroBytes(newX25519KeyPair.privateKey);

    // Re-encrypt all items with new VEK
    const oldWrappingKey = state.session.wrapping_key;
    state.session.wrapping_key = newVEK;
    const reencryptedItems: VaultItem[] = [];
    for (const item of state.session.items.values()) {
      if (item.deleted_at) continue;
      const data = decryptItem(
        oldWrappingKey,
        item.ciphertext,
        item.nonce,
        item.wrapped_key,
        personalHeader.tenant_id,
        '',
        item.id
      );
      const result = encryptItem(newVEK, data, personalHeader.tenant_id, '', item.id);
      reencryptedItems.push({
        ...item,
        ciphertext: result.ciphertext,
        nonce: result.nonce,
        wrapped_key: result.wrappedKey,
        sync_version: personalHeader.sync_version + 1,
        updated_at: Date.now(),
      });
    }
    zeroBytes(oldWrappingKey);

    personalHeader.master_key_salt = newMasterKeySalt;
    personalHeader.recovery_salt = newRecoverySalt;
    personalHeader.vek_nonce = newVEKNonce;
    personalHeader.wrapped_vek = newWrappedVEK;
    personalHeader.recovery_wrapped_vek = newRecoveryWrappedVEK;
    personalHeader.wrapped_x25519_privkey = newWrappedX25519PrivKey;
    personalHeader.x25519_wrap_nonce = newX25519WrapNonce;
    personalHeader.sync_version++;
    personalHeader.updated_at = Date.now();

    await cacheVaultHeader(personalHeader);

    // Update X25519 public key on server
    await updateUserX25519PubKey(config, tokens, newX25519PubKey);

    const rotateRequest = {
      vault_header_id: personalHeader.id,
      vault_type: 'personal' as const,
      new_master_key_salt: newMasterKeySalt,
      new_recovery_salt: newRecoverySalt,
      new_vek_nonce: newVEKNonce,
      new_wrapped_vek: newWrappedVEK,
      new_recovery_wrapped_vek: newRecoveryWrappedVEK,
      new_wrapped_x25519_privkey: newWrappedX25519PrivKey,
      new_x25519_wrap_nonce: newX25519WrapNonce,
      new_x25519_pubkey: newX25519PubKey,
      reencrypted_items: reencryptedItems,
    };

    await rotatePersonalVaultKeys(config, tokens, rotateRequest);
  } finally {
    zeroBytes(newMasterKey);
    zeroBytes(testVek);
    zeroBytes(newVEK);
  }

  return { success: true };
}

async function rotateVaultKeys() {
  if (!state.session || state.session.locked || state.session.vault_type !== 'personal') {
    return { success: false, error: 'Personal vault not unlocked' };
  }

  // This is a full rotation - generate new VEK, new X25519 keypair, re-encrypt everything
  // User must provide current master password - this would need to be passed from the UI
  return {
    success: false,
    error:
      'Full vault rotation requires master password - use CHANGE_MASTER_PASSWORD with rotation flag',
  };
}

async function getVaultHeadersList() {
  const sessionData = await loadSession();
  if (!sessionData) return { success: false, error: 'Not logged in' };

  const { config, tokens } = sessionData;
  try {
    const result = await getVaultHeaders(config, tokens);
    return { success: true, headers: result };
  } catch (err) {
    return { success: false, error: err instanceof Error ? err.message : 'Failed to load vaults' };
  }
}

async function createPersonalVault(masterPassword: string) {
  if (!masterPassword || masterPassword.length === 0) {
    return { success: false, error: 'Master password is required' };
  }

  const sessionData = await loadSession();
  if (!sessionData) return { success: false, error: 'Not logged in' };

  const { config, tokens } = sessionData;
  const deviceKey = generateDeviceKey();
  const deviceKeyId = crypto.randomUUID();
  await saveDeviceKey(deviceKeyId, deviceKey);

  const masterKeySalt = generateMasterKeySalt();
  const recoverySalt = generateRecoverySalt();
  const vekNonce = generateNonce();
  const vek = generateDeviceKey();
  const x25519KeyPair = generateX25519KeyPair();

  let wrappedVek: Uint8Array;
  let recoveryWrappedVek: Uint8Array;
  let wrappedX25519PrivKey: Uint8Array;
  let x25519WrapNonce: Uint8Array;
  let recoveryKeyB32: string;

  try {
    const masterKey = await deriveMasterKey(masterPassword, masterKeySalt, DEFAULT_ARGON2_PARAMS);

    const vekWrapKey = await deriveVEKWrapKey(masterKey, 'personal', deviceKeyId);
    const aad = new TextEncoder().encode(`ruru-vault-vek-v1:${deviceKeyId}`);
    wrappedVek = wrapKey(vekWrapKey, vek, aad);

    const x25519WrapKey = await deriveX25519WrapKey(masterKey, 'personal', deviceKeyId);
    const x25519Aad = new TextEncoder().encode(`ruru-x25519-wrap-v1:${deviceKeyId}`);
    const x25519Wrapped = wrapX25519PrivateKey(x25519WrapKey, x25519KeyPair.privateKey, x25519Aad);
    wrappedX25519PrivKey = x25519Wrapped.wrappedKey;
    x25519WrapNonce = x25519Wrapped.nonce;

    zeroBytes(masterKey);
    zeroBytes(vekWrapKey);
    zeroBytes(x25519WrapKey);

    let recoveryKey: Uint8Array = new Uint8Array();
    try {
      recoveryKey = generateRecoveryKey();
      const recoveryMasterKey = await deriveRecoveryMasterKey(
        recoveryKey,
        recoverySalt,
        DEFAULT_ARGON2_PARAMS
      );
      const recoveryVEKWrapKey = await deriveRecoveryVEKWrapKey(
        recoveryMasterKey,
        'personal',
        deviceKeyId
      );
      recoveryWrappedVek = wrapKey(recoveryVEKWrapKey, vek, aad);
      zeroBytes(recoveryMasterKey);
      zeroBytes(recoveryVEKWrapKey);
      recoveryKeyB32 = base32Encode(recoveryKey);
    } finally {
      zeroBytes(recoveryKey);
    }
  } finally {
    zeroBytes(vek);
    zeroBytes(x25519KeyPair.privateKey);
  }

  const payload = {
    device_key_id: deviceKeyId,
    argon2_params: DEFAULT_ARGON2_PARAMS,
    master_key_salt: Array.from(masterKeySalt),
    recovery_salt: Array.from(recoverySalt),
    vek_nonce: Array.from(vekNonce),
    wrapped_vek: Array.from(wrappedVek),
    recovery_wrapped_vek: Array.from(recoveryWrappedVek),
    wrapped_x25519_privkey: Array.from(wrappedX25519PrivKey),
    x25519_wrap_nonce: Array.from(x25519WrapNonce),
  };

  try {
    const created = await createPersonalVaultHeader(config, tokens, payload);
    await cacheVaultHeader(created);
    await setCurrentVaultHeaderId(created.id);
    await setCurrentVaultType('personal');
    return {
      success: true,
      vaultHeader: created,
      recoveryKey: recoveryKeyB32,
      x25519PubKey: Array.from(x25519KeyPair.publicKey),
    };
  } catch (err) {
    return { success: false, error: err instanceof Error ? err.message : 'Vault creation failed' };
  }
}

async function createClientVault(
  masterPassword: string,
  clientId: string,
  memberUserIds: string[]
) {
  if (!masterPassword || masterPassword.length === 0) {
    return { success: false, error: 'Master password is required' };
  }
  if (!clientId) {
    return { success: false, error: 'Client ID is required' };
  }

  const sessionData = await loadSession();
  if (!sessionData) return { success: false, error: 'Not logged in' };

  const { config, tokens } = sessionData;

  // Get creator's personal vault to get their X25519 private key
  const headers = await getVaultHeaders(config, tokens);
  const creatorPersonalHeader = headers.personal[0];
  if (!creatorPersonalHeader) {
    return { success: false, error: 'Personal vault required to create client vault' };
  }

  const deviceKey = await getDeviceKey(creatorPersonalHeader.device_key_id);
  if (!deviceKey) return { success: false, error: 'Device key not found' };

  const masterKey = await deriveMasterKey(
    masterPassword,
    creatorPersonalHeader.master_key_salt,
    creatorPersonalHeader.argon2_params
  );

  const deviceKeyId = creatorPersonalHeader.device_key_id;
  try {
    const x25519WrapKey = await deriveX25519WrapKey(masterKey, 'personal', deviceKeyId);
    const x25519Aad = new TextEncoder().encode(`ruru-x25519-wrap-v1:${deviceKeyId}`);
    const x25519PrivateKey = unwrapX25519PrivateKey(
      x25519WrapKey,
      creatorPersonalHeader.wrapped_x25519_privkey!,
      x25519Aad
    );

    const creatorX25519PubKey = sodium.crypto_scalarmult_base(x25519PrivateKey);

    try {
      const cvk = generateDeviceKey();
      const cvkNonce = generateNonce();

      // Wrap CVK for creator using their X25519 public key
      const creatorSealedBox = sealCVK(creatorX25519PubKey, cvk);

      // Wrap CVK for each member using their X25519 public key
      const wrappedCvks: Record<string, { wrapped_cvk: Uint8Array; nonce: Uint8Array }> = {};
      for (const memberId of memberUserIds) {
        // Fetch member's X25519 public key from server
        const memberPubKey = await getUserX25519PubKey(config, tokens, memberId);
        if (memberPubKey) {
          const memberSealedBox = sealCVK(memberPubKey, cvk);
          const nonce = generateNonce();
          wrappedCvks[memberId] = {
            wrapped_cvk: memberSealedBox.sealedBox,
            nonce,
          };
        }
      }

      // Wrap CVK for creator (also using sealed box for consistency)
      const creatorWrappedCVK = creatorSealedBox.sealedBox;

      const payload = {
        client_id: clientId,
        cvk_nonce: Array.from(cvkNonce),
        wrapped_cvk: Array.from(creatorWrappedCVK),
        wrapped_cvks: JSON.stringify(wrappedCvks),
      };

      const created = await createClientVaultHeader(config, tokens, payload);
      await cacheVaultHeader(created);
      await setCurrentVaultHeaderId(created.id);
      await setCurrentVaultType('client');

      return {
        success: true,
        vaultHeader: created,
      };
    } finally {
      zeroBytes(x25519PrivateKey);
      zeroBytes(creatorX25519PubKey);
    }
  } finally {
    zeroBytes(masterKey);
  }
}

async function getTOTPCode(
  secret: string
): Promise<{ success: boolean; code?: string; error?: string }> {
  try {
    const code = await generateTOTP(secret);
    return { success: true, code };
  } catch (err) {
    return { success: false, error: err instanceof Error ? err.message : 'TOTP generation failed' };
  }
}

async function runWatchtower(onlineCheckEnabled: boolean): Promise<any> {
  if (!state.session || state.session.locked) {
    return { success: false, error: 'Vault not unlocked' };
  }

  await updateLastActivity();

  const items = new Map<
    string,
    { id: string; type: string; password?: string; title: string; username?: string; url?: string }
  >();
  for (const [id, item] of state.session.items.entries()) {
    if (item.deleted_at) continue;
    let data: ItemData;
    try {
      if (state.session.vault_type === 'personal') {
        const personalHeader = state.session.vault_header as PersonalVaultHeader;
        data = decryptItem(
          state.session.wrapping_key,
          item.ciphertext,
          item.nonce,
          item.wrapped_key,
          personalHeader.tenant_id,
          '',
          item.id
        );
      } else {
        const clientHeader = state.session.vault_header as ClientVaultHeader;
        data = decryptItem(
          state.session.wrapping_key,
          item.ciphertext,
          item.nonce,
          item.wrapped_key,
          clientHeader.tenant_id,
          clientHeader.client_id,
          item.id
        );
      }
      items.set(id, {
        id,
        type: item.type,
        password: data.password,
        title: data.title,
        username: data.username,
        url: data.url,
      });
    } catch {
      // Skip items that can't be decrypted
    }
  }

  const report = await runWatchtowerCheck(items, onlineCheckEnabled);
  return { success: true, report };
}

async function getWatchtowerSettings(): Promise<any> {
  const result = await chrome.storage.local.get(['ruru_watchtower_online_check']);
  return {
    success: true,
    onlineCheckEnabled: result.ruru_watchtower_online_check ?? false,
  };
}

async function setWatchtowerSettings(onlineCheckEnabled: boolean): Promise<any> {
  await chrome.storage.local.set({ ruru_watchtower_online_check: onlineCheckEnabled });
  return { success: true };
}

export async function generatePassword(options: {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  symbols: boolean;
}) {
  const chars = {
    uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    lowercase: 'abcdefghijklmnopqrstuvwxyz',
    numbers: '0123456789',
    symbols: '!@#$%^&*()_+-=[]{}|;:,.<>?',
  };

  let pool = '';
  if (options.uppercase) pool += chars.uppercase;
  if (options.lowercase) pool += chars.lowercase;
  if (options.numbers) pool += chars.numbers;
  if (options.symbols) pool += chars.symbols;

  if (!pool) pool = chars.lowercase + chars.numbers;

  if (typeof crypto.getRandomValues !== 'function') {
    throw new Error('crypto.getRandomValues is not available');
  }

  const bytes = new Uint8Array(options.length);
  crypto.getRandomValues(bytes);

  const poolLength = pool.length;
  const maxByte = Math.floor(256 / poolLength) * poolLength;
  let password = '';
  for (let i = 0; i < options.length; i++) {
    let byteVal = bytes[i] ?? 0;
    while (byteVal >= maxByte) {
      const newBytes = new Uint8Array(1);
      crypto.getRandomValues(newBytes);
      byteVal = newBytes[0] ?? 0;
    }
    password += pool[byteVal % poolLength];
  }

  return { success: true, password };
}

async function createSecureSendLink(itemId: string, expiresHours: number) {
  if (!state.session || state.session.locked) {
    return { success: false, error: 'Vault not unlocked' };
  }

  const item = state.session.items.get(itemId);
  if (!item) return { success: false, error: 'Item not found' };

  const sessionData = await loadSession();
  if (!sessionData) return { success: false, error: 'Not logged in' };

  return {
    success: true,
    url: `${sessionData.config.server_address}/secure-send/${itemId}?expires=${expiresHours}h`,
    expiresAt: Date.now() + expiresHours * 60 * 60 * 1000,
  };
}

// rotateClientVaultCVKOnMemberRemoval handles CVK rotation when a member is removed.
// The removing admin must have access to the client vault and their personal vault.
// This function generates a new CVK, re-wraps it for remaining members, re-encrypts all items,
// and submits the rotation bundle to the server.
async function rotateClientVaultCVKOnMemberRemoval(
  removedUserId: string,
  masterPassword: string
): Promise<{ success: boolean; error?: string }> {
  if (!state.session || state.session.locked || state.session.vault_type !== 'client') {
    return { success: false, error: 'Client vault not unlocked' };
  }
  if (!masterPassword || masterPassword.length === 0) {
    return { success: false, error: 'Master password is required for CVK rotation' };
  }

  const sessionData = await loadSession();
  if (!sessionData) return { success: false, error: 'Not logged in' };

  const { config, tokens } = sessionData;
  const clientHeader = state.session.vault_header as ClientVaultHeader;
  const clientVaultId = clientHeader.id;

  // Get creator's personal vault to unwrap their X25519 private key
  const headers = await getVaultHeaders(config, tokens);
  const personalHeader = headers.personal[0];
  if (!personalHeader) {
    return { success: false, error: 'Personal vault not found' };
  }

  const deviceKey = await getDeviceKey(personalHeader.device_key_id);
  if (!deviceKey) return { success: false, error: 'Device key not found' };

  const masterKey = await deriveMasterKey(
    masterPassword,
    personalHeader.master_key_salt,
    personalHeader.argon2_params
  );

  const deviceKeyId = personalHeader.device_key_id;
  try {
    const x25519WrapKey = await deriveX25519WrapKey(masterKey, 'personal', deviceKeyId);
    const x25519Aad = new TextEncoder().encode(`ruru-x25519-wrap-v1:${deviceKeyId}`);
    const x25519PrivateKey = unwrapX25519PrivateKey(
      x25519WrapKey,
      personalHeader.wrapped_x25519_privkey!,
      x25519Aad
    );

    const adminX25519PubKey = sodium.crypto_scalarmult_base(x25519PrivateKey);

    try {
      // Get current wrapped CVKs and remove the removed member
      const currentWrappedCvks = JSON.parse(new TextDecoder().decode(clientHeader.wrapped_cvks));
      delete currentWrappedCvks[removedUserId];

      // Get remaining member IDs
      const remainingMemberIds = Object.keys(currentWrappedCvks);
      if (remainingMemberIds.length === 0) {
        return { success: false, error: 'Cannot rotate CVK: no remaining members' };
      }

      // Generate new CVK
      const newCvk = generateDeviceKey();
      const newCvkNonce = generateNonce();

      // Wrap new CVK for each remaining member
      const newWrappedCvks: Record<string, { wrapped_cvk: Uint8Array; nonce: Uint8Array }> = {};
      for (const memberId of remainingMemberIds) {
        const memberPubKey = await getUserX25519PubKey(config, tokens, memberId);
        if (memberPubKey) {
          const memberSealedBox = sealCVK(memberPubKey, newCvk);
          const nonce = generateNonce();
          newWrappedCvks[memberId] = {
            wrapped_cvk: memberSealedBox.sealedBox,
            nonce,
          };
        }
      }

      // Also wrap for the admin (creator) if they're still a member
      const adminSealedBox = sealCVK(adminX25519PubKey, newCvk);
      newWrappedCvks[personalHeader.user_id] = {
        wrapped_cvk: adminSealedBox.sealedBox,
        nonce: generateNonce(),
      };

      // Re-encrypt all items with new CVK
      const reencryptedItems: VaultItem[] = [];
      for (const item of state.session.items.values()) {
        if (item.deleted_at) continue;

        // Decrypt with old CVK (current wrapping key)
        let itemData: ItemData;
        try {
          itemData = decryptItem(
            state.session.wrapping_key,
            item.ciphertext,
            item.nonce,
            item.wrapped_key,
            clientHeader.tenant_id,
            clientHeader.client_id,
            item.id
          );
        } catch {
          continue; // Skip items that can't be decrypted
        }

        // Encrypt with new CVK
        const result = encryptItem(newCvk, itemData, clientHeader.tenant_id, clientHeader.client_id, item.id);
        reencryptedItems.push({
          ...item,
          ciphertext: result.ciphertext,
          nonce: result.nonce,
          wrapped_key: result.wrappedKey,
          sync_version: clientHeader.sync_version + 1,
          updated_at: Date.now(),
        });
      }

      // Prepare rotation request
      const rotationRequest = {
        client_vault_id: clientVaultId,
        new_cvk_nonce: Array.from(newCvkNonce),
        new_wrapped_cvk: Array.from(newWrappedCvks[personalHeader.user_id]?.wrapped_cvk ?? adminSealedBox.sealedBox),
        new_wrapped_cvks: JSON.stringify(newWrappedCvks),
        reencrypted_items: reencryptedItems,
        removed_user_id: removedUserId,
      };

      // Submit to server
      const result = await rotateClientVaultCVK(config, tokens, rotationRequest);

      // Update local state
      state.session.wrapping_key = newCvk;
      state.session.vault_header = result.client_vault_header;
      for (const item of result.items) {
        state.session.items.set(item.id, item);
      }
      await cacheVaultItems(clientVaultId, Array.from(state.session.items.values()));
      await cacheVaultHeader(result.client_vault_header);

      return { success: true };
    } finally {
      zeroBytes(x25519PrivateKey);
      zeroBytes(adminX25519PubKey);
    }
  } finally {
    zeroBytes(masterKey);
  }
}

chrome.runtime.onStartup.addListener(() => {
  // Extension started
});

// Placeholder functions that need API client implementations
async function updateUserX25519PubKey(
  _config: ServerConfig,
  _tokens: AuthTokens,
  _pubKey: Uint8Array
): Promise<void> {
  // Would call API to update user's X25519 public key
}

async function getUserX25519PubKey(
  _config: ServerConfig,
  _tokens: AuthTokens,
  _userId: string
): Promise<Uint8Array | null> {
  // Would call API to get user's X25519 public key
  return null;
}
