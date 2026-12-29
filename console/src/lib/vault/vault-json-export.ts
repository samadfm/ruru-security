// SPDX-License-Identifier: AGPL-3.0-only
// exportVaultJson converts vault items into the unencrypted vault
// JSON import format: encrypted is false, with a folders array and an items
// array of type 1 logins (name, notes, login.username/password/totp/uris).
// The output contains plaintext secrets, so the caller must protect the
// exported file as vault-grade sensitive data. See docs/design/B-060-password-vault.md.

export interface VaultJsonUri {
  readonly uri: string;
}

export interface VaultJsonLogin {
  readonly username?: string;
  readonly password?: string;
  readonly totp?: string;
  readonly uris: readonly VaultJsonUri[];
}

export interface VaultJsonItem {
  readonly name: string;
  readonly notes?: string;
  readonly folder?: string;
  readonly login: VaultJsonLogin;
}

export interface VaultJsonFolder {
  readonly id: string;
  readonly name: string;
}

export interface VaultJsonLoginJson {
  readonly username: string;
  readonly password: string;
  readonly totp: string;
  readonly uris: readonly VaultJsonUri[];
}

export interface VaultJsonItemJson {
  readonly type: 1;
  readonly name: string;
  readonly notes: string;
  folderId?: string;
  readonly login: VaultJsonLoginJson;
}

export interface VaultJsonJson {
  readonly encrypted: false;
  readonly folders: readonly VaultJsonFolder[];
  readonly items: readonly VaultJsonItemJson[];
}

// Returns a stable folder id per folder name so items that share a folder
// reference the same folder, and each folder appears once in the output.
function folderIdFor(name: string | undefined, folders: VaultJsonFolder[], seen: Set<string>): string | undefined {
  if (!name) {
    return undefined;
  }
  if (seen.has(name)) {
    return folders.find((folder) => folder.name === name)?.id;
  }
  const id = `folder-${folders.length + 1}`;
  folders.push({ id, name });
  seen.add(name);
  return id;
}

export function exportVaultJson(items: readonly VaultJsonItem[]): VaultJsonJson {
  const folders: VaultJsonFolder[] = [];
  const seen = new Set<string>();

  const exportItems: VaultJsonItemJson[] = [];
  for (const item of items) {
    const login = item.login ?? {};
    const uris: VaultJsonUri[] = [];
    for (const uri of login.uris ?? []) {
      uris.push({ uri: uri.uri });
    }
    const folderId = folderIdFor(item.folder, folders, seen);
    const entry: VaultJsonItemJson = {
      type: 1,
      name: item.name,
      notes: item.notes ?? '',
      login: {
        username: login.username ?? '',
        password: login.password ?? '',
        totp: login.totp ?? '',
        uris,
      },
    };
    if (folderId) {
      entry.folderId = folderId;
    }
    exportItems.push(entry);
  }

  return {
    encrypted: false,
    folders,
    items: exportItems,
  };
}
