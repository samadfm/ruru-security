// SPDX-License-Identifier: AGPL-3.0-only
// parseVaultJson reads an unencrypted vault JSON export and returns the
// logins, secure notes and cards it contains. The file size is checked before
// parsing, encrypted exports are rejected, and item values are never logged.
// Item types other than login, secure note and card are skipped.

const maxFileBytes = 5 * 1024 * 1024;
const maxFieldChars = 4096;

export interface VaultJsonImportLogin {
  readonly username: string;
  readonly password: string;
  readonly totp: string;
  readonly uris: readonly { readonly uri: string }[];
}

export interface VaultJsonImportCard {
  readonly cardholderName: string;
  readonly brand: string;
  readonly number: string;
  readonly expirationMonth: string;
  readonly expirationYear: string;
  readonly code: string;
}

export interface VaultJsonImportSecureNote {
  readonly noteType: string;
  readonly textContent: string;
}

export interface VaultJsonImportItem {
  readonly type: 1 | 2 | 3;
  readonly name: string;
  readonly notes: string;
  readonly folder: string | undefined;
  readonly login?: VaultJsonImportLogin;
  readonly card?: VaultJsonImportCard;
  readonly secureNote?: VaultJsonImportSecureNote;
}

export interface VaultJsonImportFolder {
  readonly id: string;
  readonly name: string;
}

export interface VaultJsonImportResult {
  readonly folders: readonly VaultJsonImportFolder[];
  readonly items: readonly VaultJsonImportItem[];
}

export class VaultJsonImportError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'VaultJsonImportError';
  }
}

function requireString(value: unknown, field: string): string {
  if (typeof value !== 'string') {
    throw new VaultJsonImportError(`${field} must be text.`);
  }
  if (value.length > maxFieldChars) {
    throw new VaultJsonImportError(`${field} is too long. Maximum ${maxFieldChars} characters.`);
  }
  return value;
}

function requireObject(value: unknown, field: string): Record<string, unknown> {
  if (value === null || typeof value !== 'object') {
    throw new VaultJsonImportError(`${field} must be an object.`);
  }
  return value as Record<string, unknown>;
}

function optionalString(object: Record<string, unknown>, key: string): string {
  const value = object[key];
  if (value === undefined) return '';
  return requireString(value, key);
}

function readUris(value: unknown): readonly { readonly uri: string }[] {
  if (!Array.isArray(value)) {
    throw new VaultJsonImportError('Login uris must be a list.');
  }
  const uris: { readonly uri: string }[] = [];
  for (const entry of value) {
    const uriObject = requireObject(entry, 'Login uri');
    uris.push({ uri: requireString(uriObject.uri, 'Uri') });
  }
  return uris;
}

function parseLogin(
  source: Record<string, unknown>,
  name: string,
  notes: string,
  folder: string | undefined,
): VaultJsonImportItem {
  const loginRaw = source.login;
  const loginObject = loginRaw === undefined ? {} : requireObject(loginRaw, 'Login details');
  const urisRaw = loginObject.uris;
  const uris = urisRaw === undefined ? [] : readUris(urisRaw);
  const login: VaultJsonImportLogin = {
    username: optionalString(loginObject, 'username'),
    password: optionalString(loginObject, 'password'),
    totp: optionalString(loginObject, 'totp'),
    uris,
  };
  return { type: 1, name, notes, folder, login };
}

function parseSecureNote(
  source: Record<string, unknown>,
  name: string,
  notes: string,
  folder: string | undefined,
): VaultJsonImportItem {
  const secureNoteRaw = source.secureNote;
  const secureNoteObject =
    secureNoteRaw === undefined ? {} : requireObject(secureNoteRaw, 'Secure note details');
  const secureNote: VaultJsonImportSecureNote = {
    noteType: optionalString(secureNoteObject, 'type'),
    textContent: optionalString(secureNoteObject, 'textContent'),
  };
  return { type: 2, name, notes, folder, secureNote };
}

function parseCard(
  source: Record<string, unknown>,
  name: string,
  notes: string,
  folder: string | undefined,
): VaultJsonImportItem {
  const cardRaw = source.card;
  const cardObject = cardRaw === undefined ? {} : requireObject(cardRaw, 'Card details');
  const card: VaultJsonImportCard = {
    cardholderName: optionalString(cardObject, 'cardholderName'),
    brand: optionalString(cardObject, 'brand'),
    number: optionalString(cardObject, 'number'),
    expirationMonth: optionalString(cardObject, 'expirationMonth'),
    expirationYear: optionalString(cardObject, 'expirationYear'),
    code: optionalString(cardObject, 'code'),
  };
  return { type: 3, name, notes, folder, card };
}

function parseItem(raw: unknown): VaultJsonImportItem | null {
  if (raw === null || typeof raw !== 'object') {
    throw new VaultJsonImportError('Each item must be an object.');
  }
  const source = raw as Record<string, unknown>;

  const type = source.type;
  if (type !== 1 && type !== 2 && type !== 3) {
    return null;
  }

  const name = requireString(source.name, 'Item name');
  const notesRaw = source.notes;
  const notes = notesRaw === undefined ? '' : requireString(notesRaw, 'Item notes');
  const folderRaw = source.folderId;
  const folder = folderRaw === undefined ? undefined : requireString(folderRaw, 'Folder id');

  if (type === 1) return parseLogin(source, name, notes, folder);
  if (type === 2) return parseSecureNote(source, name, notes, folder);
  return parseCard(source, name, notes, folder);
}

export function parseVaultJson(text: string): VaultJsonImportResult {
  const byteLength = new TextEncoder().encode(text).length;
  if (byteLength > maxFileBytes) {
    throw new VaultJsonImportError('File is too large. Maximum size is 5 MiB.');
  }

  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new VaultJsonImportError('File is not valid JSON.');
  }

  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new VaultJsonImportError('File is not a valid vault JSON export.');
  }
  const exportFile = raw as Record<string, unknown>;

  if (exportFile.encrypted === true) {
    throw new VaultJsonImportError('Encrypted exports are not supported.');
  }
  if (exportFile.encrypted !== false) {
    throw new VaultJsonImportError('File is not a valid unencrypted vault JSON export.');
  }

  const folders: VaultJsonImportFolder[] = [];
  const foldersRaw = exportFile.folders;
  if (foldersRaw !== undefined) {
    if (!Array.isArray(foldersRaw)) {
      throw new VaultJsonImportError('folders must be a list.');
    }
    for (const folderRaw of foldersRaw) {
      const folderObject = requireObject(folderRaw, 'Each folder');
      folders.push({
        id: requireString(folderObject.id, 'Folder id'),
        name: requireString(folderObject.name, 'Folder name'),
      });
    }
  }

  const items: VaultJsonImportItem[] = [];
  const itemsRaw = exportFile.items;
  if (itemsRaw !== undefined) {
    if (!Array.isArray(itemsRaw)) {
      throw new VaultJsonImportError('items must be a list.');
    }
    for (const itemRaw of itemsRaw) {
      const item = parseItem(itemRaw);
      if (item !== null) {
        items.push(item);
      }
    }
  }

  return { folders, items };
}
