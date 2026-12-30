// SPDX-License-Identifier: AGPL-3.0-only
// Offline read cache for the password vault. Stores ONLY encrypted vault
// headers and encrypted items (ciphertext, nonce, wrapped key) in IndexedDB.
// Plaintext items, master passwords, and decrypted keys are never stored here.

import type { ApiVaultHeader, ApiVaultItem } from '../api';

export interface EncryptedVaultSnapshot {
  readonly header: ApiVaultHeader;
  readonly items: readonly ApiVaultItem[];
  readonly syncedAt: string;
}

const DB_NAME = 'ruru-vault-offline-cache-v1';
const STORE_NAME = 'snapshots';

const memoryFallback = new Map<string, EncryptedVaultSnapshot>();

function hasIndexedDB(): boolean {
  return typeof indexedDB !== 'undefined' && indexedDB !== null;
}

function openDB(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, { keyPath: 'header.id' });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('Unable to open offline vault cache.'));
  });
}

export async function saveEncryptedVaultSnapshot(
  header: ApiVaultHeader,
  items: readonly ApiVaultItem[],
  syncedAt = new Date().toISOString(),
): Promise<void> {
  const snapshot: EncryptedVaultSnapshot = {
    header: { ...header },
    items: items.map((item) => ({ ...item })),
    syncedAt,
  };
  memoryFallback.set(header.id, snapshot);
  if (!hasIndexedDB()) return;
  try {
    const db = await openDB();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      tx.objectStore(STORE_NAME).put(snapshot);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('Unable to save offline snapshot.'));
    });
    db.close();
  } catch {
    // Memory fallback already holds the encrypted snapshot for this session.
  }
}

export async function loadEncryptedVaultSnapshot(
  headerId: string,
): Promise<EncryptedVaultSnapshot | null> {
  if (hasIndexedDB()) {
    try {
      const db = await openDB();
      const result = await new Promise<EncryptedVaultSnapshot | null>((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, 'readonly');
        const req = tx.objectStore(STORE_NAME).get(headerId);
        req.onsuccess = () => resolve((req.result as EncryptedVaultSnapshot | undefined) ?? null);
        req.onerror = () => reject(req.error ?? new Error('Unable to read offline snapshot.'));
      });
      db.close();
      if (result) {
        memoryFallback.set(headerId, result);
        return result;
      }
    } catch {
      // Fall through to memory cache.
    }
  }
  return memoryFallback.get(headerId) ?? null;
}

export async function listEncryptedVaultSnapshots(): Promise<EncryptedVaultSnapshot[]> {
  if (hasIndexedDB()) {
    try {
      const db = await openDB();
      const results = await new Promise<EncryptedVaultSnapshot[]>((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, 'readonly');
        const req = tx.objectStore(STORE_NAME).getAll();
        req.onsuccess = () => resolve((req.result as EncryptedVaultSnapshot[]) ?? []);
        req.onerror = () => reject(req.error ?? new Error('Unable to list offline snapshots.'));
      });
      db.close();
      for (const snap of results) {
        memoryFallback.set(snap.header.id, snap);
      }
      return results;
    } catch {
      // Fall through to memory cache.
    }
  }
  return Array.from(memoryFallback.values());
}

export async function clearEncryptedVaultCache(): Promise<void> {
  memoryFallback.clear();
  if (!hasIndexedDB()) return;
  try {
    const db = await openDB();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      tx.objectStore(STORE_NAME).clear();
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('Unable to clear offline cache.'));
    });
    db.close();
  } catch {
    // Ignore cleanup errors when storage is unavailable.
  }
}
