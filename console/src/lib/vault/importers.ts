// SPDX-License-Identifier: AGPL-3.0-only
// Vault import parsers for Chrome CSV, Edge CSV, Firefox CSV, and Ruru JSON
// (both encrypted and unencrypted), with duplicate detection for import preview.

import type {
  DecryptedVaultItem,
  EncryptedRuruExport,
  PlainRuruExport,
  VaultItemKind,
  VaultItemPayload,
} from './crypto';

const MAX_IMPORT_BYTES = 5 * 1024 * 1024;
const MAX_FIELD_LENGTH = 4096;

export type ImportSourceFormat = 'chrome-csv' | 'edge-csv' | 'firefox-csv' | 'ruru-json' | 'ruru-encrypted-json';

export interface ImportCandidate {
  readonly index: number;
  readonly type: VaultItemKind;
  readonly payload: VaultItemPayload;
  readonly isDuplicate: boolean;
  readonly duplicateReason: string;
}

export interface ImportPreviewResult {
  readonly format: ImportSourceFormat;
  readonly candidates: readonly ImportCandidate[];
  readonly duplicateCount: number;
  readonly newCount: number;
}

function clampField(value: string): string {
  const trimmed = value.trim();
  return trimmed.length > MAX_FIELD_LENGTH ? trimmed.slice(0, MAX_FIELD_LENGTH) : trimmed;
}

// RFC 4180 compliant CSV parser supporting quoted commas, escaped quotes, and embedded newlines.
export function parseCSV(text: string): string[][] {
  const clean = text.replace(/^\uFEFF/, '');
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i]!;
    if (inQuotes) {
      if (ch === '"') {
        if (clean[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field);
      field = '';
    } else if (ch === '\r') {
      if (clean[i + 1] === '\n') i++;
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else if (ch === '\n') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows.filter((r) => r.some((cell) => cell.trim().length > 0));
}

function hostFromUrl(rawUrl: string): string {
  if (!rawUrl.trim()) return '';
  try {
    return new URL(rawUrl.trim()).hostname.toLowerCase();
  } catch {
    return rawUrl.trim().toLowerCase();
  }
}

function normalizeText(value: string | undefined): string {
  return (value ?? '').trim().toLowerCase();
}

function findDuplicateReason(
  type: VaultItemKind,
  payload: VaultItemPayload,
  existing: readonly DecryptedVaultItem[],
): string {
  const nameNorm = normalizeText(payload.name);
  const userNorm = normalizeText(payload.username);
  const hostNorm = hostFromUrl(payload.url ?? '');

  for (const item of existing) {
    if (item.deleted_at) continue;
    if (item.type !== type) continue;
    const exName = normalizeText(item.payload.name);
    if (type === 'password') {
      const exUser = normalizeText(item.payload.username);
      const exHost = hostFromUrl(item.payload.url ?? '');
      if (hostNorm && exHost && hostNorm === exHost && userNorm === exUser) {
        return 'Matches existing login for this website and username';
      }
      if (nameNorm && exName === nameNorm && userNorm === exUser) {
        return 'Matches existing login name and username';
      }
    } else if (nameNorm && exName === nameNorm) {
      return 'Matches existing item with the same name';
    }
  }
  return '';
}

function parseBrowserCSV(
  text: string,
  hint: 'auto' | 'chrome-csv' | 'edge-csv' | 'firefox-csv',
): { format: ImportSourceFormat; items: Array<{ type: VaultItemKind; payload: VaultItemPayload }> } {
  const rows = parseCSV(text);
  if (rows.length < 2) {
    throw new Error('CSV file has no data rows to import.');
  }
  const headers = rows[0]!.map((h) => h.trim().toLowerCase());
  const idxUrl = headers.indexOf('url');
  const idxUsername = headers.indexOf('username');
  const idxPassword = headers.indexOf('password');
  const idxName = headers.indexOf('name');
  const idxNote = headers.indexOf('note') !== -1 ? headers.indexOf('note') : headers.indexOf('notes');
  const idxFolder = headers.indexOf('folder');

  if (idxUrl === -1 && idxUsername === -1 && idxPassword === -1) {
    throw new Error('Unrecognised CSV columns. Export from Chrome, Edge or Firefox first.');
  }

  let detected: ImportSourceFormat;
  if (hint !== 'auto') {
    detected = hint;
  } else if (headers.includes('httprealm') || headers.includes('formactionorigin') || headers.includes('guid')) {
    detected = 'firefox-csv';
  } else {
    detected = 'chrome-csv';
  }

  const items: Array<{ type: VaultItemKind; payload: VaultItemPayload }> = [];
  for (let i = 1; i < rows.length; i++) {
    const r = rows[i]!;
    const url = idxUrl >= 0 ? clampField(r[idxUrl] ?? '') : '';
    const username = idxUsername >= 0 ? clampField(r[idxUsername] ?? '') : '';
    const password = idxPassword >= 0 ? clampField(r[idxPassword] ?? '') : '';
    const notes = idxNote >= 0 ? clampField(r[idxNote] ?? '') : '';
    const folder = idxFolder >= 0 ? clampField(r[idxFolder] ?? '') : '';
    const rawName = idxName >= 0 ? clampField(r[idxName] ?? '') : '';
    const fallbackName = hostFromUrl(url) || username || `Imported login ${i}`;
    const name = rawName || fallbackName;
    if (!name && !username && !password && !url) continue;

    items.push({
      type: 'password',
      payload: {
        name,
        ...(folder ? { folder } : {}),
        username,
        password,
        url,
        ...(notes ? { notes } : {}),
      },
    });
  }

  if (items.length === 0) {
    throw new Error('No login entries were found in the CSV file.');
  }
  return { format: detected, items };
}

export function isEncryptedRuruJson(text: string): boolean {
  try {
    const parsed = JSON.parse(text) as Record<string, unknown>;
    return parsed?.format === 'ruru-vault-export' && parsed?.encrypted === true;
  } catch {
    return false;
  }
}

export async function previewVaultImport(
  fileText: string,
  existingItems: readonly DecryptedVaultItem[],
  options: {
    readonly sourceHint?: 'auto' | ImportSourceFormat;
    readonly exportPassphrase?: string;
    readonly decryptExport?: (doc: EncryptedRuruExport, passphrase: string) => Promise<PlainRuruExport>;
  } = {},
): Promise<ImportPreviewResult> {
  const bytes = new TextEncoder().encode(fileText).length;
  if (bytes > MAX_IMPORT_BYTES) {
    throw new Error('Import file is too large. Maximum size is 5 MiB.');
  }
  const trimmed = fileText.trim();
  if (!trimmed) {
    throw new Error('Import file is empty.');
  }

  const hint = options.sourceHint ?? 'auto';
  let format: ImportSourceFormat;
  const parsedItems: Array<{ type: VaultItemKind; payload: VaultItemPayload }> = [];

  const looksJson = trimmed.startsWith('{') || hint === 'ruru-json' || hint === 'ruru-encrypted-json';
  if (looksJson) {
    let rawDoc: Record<string, unknown>;
    try {
      rawDoc = JSON.parse(trimmed) as Record<string, unknown>;
    } catch {
      throw new Error('File is not valid JSON.');
    }

    if (rawDoc.format === 'ruru-vault-export' && rawDoc.encrypted === true) {
      format = 'ruru-encrypted-json';
      if (!options.decryptExport) {
        throw new Error('Encrypted export decryption handler is not configured.');
      }
      const plain = await options.decryptExport(
        rawDoc as unknown as EncryptedRuruExport,
        options.exportPassphrase ?? '',
      );
      for (const item of plain.items ?? []) {
        parsedItems.push({
          type: item.type,
          payload: {
            name: clampField(item.name || 'Untitled item'),
            ...(item.folder ? { folder: clampField(item.folder) } : {}),
            ...(item.favourite ? { favourite: true } : {}),
            ...(item.username ? { username: clampField(item.username) } : {}),
            ...(item.password ? { password: clampField(item.password) } : {}),
            ...(item.url ? { url: clampField(item.url) } : {}),
            ...(item.totp_secret ? { totp_secret: clampField(item.totp_secret) } : {}),
            ...(item.notes ? { notes: clampField(item.notes) } : {}),
            ...(item.card ? { card: item.card } : {}),
            ...(item.identity ? { identity: item.identity } : {}),
          },
        });
      }
    } else if (rawDoc.format === 'ruru-vault-export' && rawDoc.encrypted === false) {
      format = 'ruru-json';
      const rawItems = Array.isArray(rawDoc.items) ? (rawDoc.items as Array<Record<string, unknown>>) : [];
      for (const entry of rawItems) {
        const kind = (entry.type as VaultItemKind) || 'password';
        if (!['password', 'note', 'card', 'identity'].includes(kind)) continue;
        parsedItems.push({
          type: kind,
          payload: {
            name: clampField(String(entry.name ?? 'Untitled item')),
            ...(typeof entry.folder === 'string' && entry.folder ? { folder: clampField(entry.folder) } : {}),
            ...(entry.favourite === true ? { favourite: true } : {}),
            ...(typeof entry.username === 'string' && entry.username ? { username: clampField(entry.username) } : {}),
            ...(typeof entry.password === 'string' && entry.password ? { password: clampField(entry.password) } : {}),
            ...(typeof entry.url === 'string' && entry.url ? { url: clampField(entry.url) } : {}),
            ...(typeof entry.totp_secret === 'string' && entry.totp_secret ? { totp_secret: clampField(entry.totp_secret) } : {}),
            ...(typeof entry.notes === 'string' && entry.notes ? { notes: clampField(entry.notes) } : {}),
            ...(entry.card && typeof entry.card === 'object' ? { card: entry.card as VaultItemPayload['card'] } : {}),
            ...(entry.identity && typeof entry.identity === 'object' ? { identity: entry.identity as VaultItemPayload['identity'] } : {}),
          },
        });
      }
    } else {
      // Generic unencrypted vault JSON (type 1 login, type 2 note, type 3 card).
      format = 'ruru-json';
      if (rawDoc.encrypted === true) {
        throw new Error('Encrypted exports must use the Ruru encrypted JSON format.');
      }
      const folderNames = new Map<string, string>();
      if (Array.isArray(rawDoc.folders)) {
        for (const f of rawDoc.folders as Array<Record<string, unknown>>) {
          if (typeof f?.id === 'string' && typeof f?.name === 'string') {
            folderNames.set(f.id, f.name);
          }
        }
      }
      const rawItems = Array.isArray(rawDoc.items) ? (rawDoc.items as Array<Record<string, unknown>>) : [];
      for (const item of rawItems) {
        const folderId = typeof item.folderId === 'string' ? item.folderId : undefined;
        const folderName = folderId ? (folderNames.get(folderId) ?? folderId) : undefined;
        const itemName = typeof item.name === 'string' ? item.name : '';
        const itemNotes = typeof item.notes === 'string' ? item.notes : '';
        if (item.type === 1) {
          const login = (item.login && typeof item.login === 'object' ? item.login : {}) as Record<string, unknown>;
          const uris = Array.isArray(login.uris) ? (login.uris as Array<Record<string, unknown>>) : [];
          parsedItems.push({
            type: 'password',
            payload: {
              name: clampField(itemName || 'Imported login'),
              ...(folderName ? { folder: clampField(folderName) } : {}),
              username: clampField(typeof login.username === 'string' ? login.username : ''),
              password: clampField(typeof login.password === 'string' ? login.password : ''),
              url: clampField(typeof uris[0]?.uri === 'string' ? uris[0].uri : ''),
              totp_secret: clampField(typeof login.totp === 'string' ? login.totp : ''),
              notes: clampField(itemNotes),
            },
          });
        } else if (item.type === 2) {
          const sn = (item.secureNote && typeof item.secureNote === 'object' ? item.secureNote : {}) as Record<string, unknown>;
          parsedItems.push({
            type: 'note',
            payload: {
              name: clampField(itemName || 'Imported note'),
              ...(folderName ? { folder: clampField(folderName) } : {}),
              notes: clampField((typeof sn.textContent === 'string' ? sn.textContent : '') || itemNotes),
            },
          });
        } else if (item.type === 3 && item.card && typeof item.card === 'object') {
          const card = item.card as Record<string, unknown>;
          const expiry = [
            typeof card.expirationMonth === 'string' ? card.expirationMonth : '',
            typeof card.expirationYear === 'string' ? card.expirationYear : '',
          ].filter(Boolean).join('/');
          parsedItems.push({
            type: 'card',
            payload: {
              name: clampField(itemName || 'Imported card'),
              ...(folderName ? { folder: clampField(folderName) } : {}),
              notes: clampField(itemNotes),
              card: {
                cardholder_name: clampField(typeof card.cardholderName === 'string' ? card.cardholderName : ''),
                brand: clampField(typeof card.brand === 'string' ? card.brand : ''),
                number: clampField(typeof card.number === 'string' ? card.number : ''),
                expiry: clampField(expiry),
                cvv: clampField(typeof card.code === 'string' ? card.code : ''),
              },
            },
          });
        }
      }
    }
  } else {
    const csvHint =
      hint === 'chrome-csv' || hint === 'edge-csv' || hint === 'firefox-csv' ? hint : 'auto';
    const csvParsed = parseBrowserCSV(trimmed, csvHint);
    format = csvParsed.format;
    parsedItems.push(...csvParsed.items);
  }

  let duplicateCount = 0;
  const candidates: ImportCandidate[] = parsedItems.map((entry, idx) => {
    const reason = findDuplicateReason(entry.type, entry.payload, existingItems);
    const isDuplicate = reason.length > 0;
    if (isDuplicate) duplicateCount++;
    return {
      index: idx,
      type: entry.type,
      payload: entry.payload,
      isDuplicate,
      duplicateReason: reason,
    };
  });

  return {
    format,
    candidates,
    duplicateCount,
    newCount: candidates.length - duplicateCount,
  };
}
