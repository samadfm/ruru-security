<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { Button, Modal, Tabs, Badge, Input } from '../lib/ui';
  import {
    buildPlainRuruExport,
    decryptRuruExport,
    encryptRuruExport,
    MIN_MASTER_PASSWORD_LENGTH,
    unlockVaultWithMasterPassword,
    zeroBytes,
    type DecryptedVaultItem,
    type VaultHeaderCryptoMaterial,
    type VaultItemKind,
    type VaultItemPayload,
  } from '../lib/vault/crypto';
  import {
    isEncryptedRuruJson,
    previewVaultImport,
    type ImportPreviewResult,
    type ImportSourceFormat,
  } from '../lib/vault/importers';
  import { ruruApi } from '../lib/api';

  interface Props {
    readonly open: boolean;
    readonly vaultHeaderId: string;
    readonly vaultType: 'personal' | 'client';
    readonly vaultHeader: VaultHeaderCryptoMaterial;
    readonly items: readonly DecryptedVaultItem[];
    readonly offline: boolean;
    readonly onclose: () => void;
    readonly onImportItems: (
      entries: ReadonlyArray<{ readonly type: VaultItemKind; readonly payload: VaultItemPayload }>,
    ) => Promise<void>;
  }

  let {
    open,
    vaultHeaderId,
    vaultType,
    vaultHeader,
    items,
    offline,
    onclose,
    onImportItems,
  }: Props = $props();

  let activeTab = $state<'import' | 'export'>('import');
  let sourceHint = $state<'auto' | ImportSourceFormat>('auto');
  let fileText = $state('');
  let fileName = $state('');
  let needsDecryptPass = $state(false);
  let importPassphrase = $state('');
  let preview = $state<ImportPreviewResult | null>(null);
  let skipDuplicates = $state(true);
  let importing = $state(false);

  // Export state
  let exportPassword = $state('');
  let exportPasswordConfirm = $state('');
  let plainMasterPassword = $state('');
  let plainWarningAck = $state(false);
  let exporting = $state(false);

  let errorMsg = $state('');
  let statusMsg = $state('');

  $effect(() => {
    if (!open) return;
    errorMsg = '';
    statusMsg = '';
    preview = null;
    fileText = '';
    fileName = '';
    needsDecryptPass = false;
    importPassphrase = '';
    exportPassword = '';
    exportPasswordConfirm = '';
    plainMasterPassword = '';
    plainWarningAck = false;
  });

  async function handleFileChange(event: Event): Promise<void> {
    const input = event.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    if (!file) return;
    errorMsg = '';
    statusMsg = '';
    preview = null;
    fileName = file.name;
    try {
      fileText = await file.text();
      needsDecryptPass = isEncryptedRuruJson(fileText);
      if (!needsDecryptPass) {
        await runPreview();
      }
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Unable to read selected file.';
    }
  }

  async function runPreview(): Promise<void> {
    errorMsg = '';
    statusMsg = '';
    try {
      preview = await previewVaultImport(fileText, items, {
        sourceHint,
        exportPassphrase: importPassphrase,
        decryptExport: decryptRuruExport,
      });
    } catch (err) {
      preview = null;
      errorMsg = err instanceof Error ? err.message : 'Unable to parse import file.';
    }
  }

  async function confirmImport(): Promise<void> {
    if (!preview || offline) return;
    const selected = preview.candidates.filter((c) => !skipDuplicates || !c.isDuplicate);
    if (selected.length === 0) {
      errorMsg = 'There are no new items to import.';
      return;
    }
    importing = true;
    errorMsg = '';
    try {
      await onImportItems(selected.map((c) => ({ type: c.type, payload: c.payload })));
      statusMsg = `Imported ${selected.length} item(s) into your encrypted vault.`;
      preview = null;
      fileText = '';
      fileName = '';
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Import failed.';
    } finally {
      importing = false;
    }
  }

  function downloadJson(filename: string, data: unknown): void {
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.click();
    URL.revokeObjectURL(url);
  }

  async function handleEncryptedExport(): Promise<void> {
    errorMsg = '';
    statusMsg = '';
    if (exportPassword.length < MIN_MASTER_PASSWORD_LENGTH) {
      errorMsg = `Export password must be at least ${MIN_MASTER_PASSWORD_LENGTH} characters.`;
      return;
    }
    if (exportPassword !== exportPasswordConfirm) {
      errorMsg = 'Export password and confirmation do not match.';
      return;
    }
    exporting = true;
    try {
      const encryptedDoc = await encryptRuruExport(items, exportPassword);
      const stamp = new Date().toISOString().slice(0, 10);
      downloadJson(`ruru-vault-encrypted-${stamp}.json`, encryptedDoc);
      exportPassword = '';
      exportPasswordConfirm = '';
      statusMsg = 'Encrypted Ruru vault export downloaded.';
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Encrypted export failed.';
    } finally {
      exporting = false;
    }
  }

  async function handlePlainExport(): Promise<void> {
    errorMsg = '';
    statusMsg = '';
    if (offline) {
      errorMsg = 'Plaintext export requires a server connection for passkey step up verification.';
      return;
    }
    if (!plainWarningAck) {
      errorMsg = 'Confirm that you understand the plaintext export warning.';
      return;
    }
    if (!plainMasterPassword) {
      errorMsg = 'Re-enter your master password to continue.';
      return;
    }
    exporting = true;
    let verifiedVek: Uint8Array | null = null;
    try {
      verifiedVek = await unlockVaultWithMasterPassword(vaultHeader, plainMasterPassword);
      await ruruApi.authorizeVaultPlainExport(vaultHeaderId, vaultType);
      const plainDoc = buildPlainRuruExport(items);
      const stamp = new Date().toISOString().slice(0, 10);
      downloadJson(`ruru-vault-plain-${stamp}.json`, plainDoc);
      plainMasterPassword = '';
      plainWarningAck = false;
      statusMsg = 'Unencrypted export downloaded. Move it to a safe location and delete temporary copies.';
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Plaintext export failed.';
    } finally {
      zeroBytes(verifiedVek);
      exporting = false;
    }
  }
</script>

<Modal {open} title="Import and export vault" {onclose}>
  <div class="ie-stack">
    <Tabs
      tabs={[
        { id: 'import', label: 'Import' },
        { id: 'export', label: 'Export' },
      ]}
      active={activeTab}
      onchange={(id) => {
        activeTab = id as 'import' | 'export';
        errorMsg = '';
        statusMsg = '';
      }}
    />

    {#if errorMsg}
      <div class="glass-notice glass-notice--warning" role="alert">{errorMsg}</div>
    {/if}
    {#if statusMsg}
      <div class="glass-notice glass-notice--success" role="status">{statusMsg}</div>
    {/if}

    {#if activeTab === 'import'}
      {#if offline}
        <div class="glass-notice glass-notice--warning" role="status">
          Offline mode is read only. Reconnect to the server to import items.
        </div>
      {/if}

      <div class="ie-field">
        <label for="vault-import-source" class="ie-label">File source</label>
        <select id="vault-import-source" class="ie-select" bind:value={sourceHint}>
          <option value="auto">Auto detect (Chrome, Edge, Firefox CSV or Ruru JSON)</option>
          <option value="chrome-csv">Chrome CSV</option>
          <option value="edge-csv">Edge CSV</option>
          <option value="firefox-csv">Firefox CSV</option>
          <option value="ruru-json">Ruru JSON</option>
        </select>
      </div>

      <div class="ie-field">
        <label for="vault-import-file" class="ie-label">Choose CSV or JSON file</label>
        <input
          id="vault-import-file"
          type="file"
          accept=".csv,.json,text/csv,application/json"
          onchange={handleFileChange}
          disabled={offline}
        />
        {#if fileName}
          <span class="ie-muted">Selected: {fileName}</span>
        {/if}
      </div>

      {#if needsDecryptPass}
        <div class="ie-row">
          <div style="flex: 1;">
            <Input
              id="vault-import-pass"
              label="Encrypted export password"
              type="password"
              bind:value={importPassphrase}
            />
          </div>
          <Button variant="secondary" onclick={runPreview} disabled={!importPassphrase}>
            Preview file
          </Button>
        </div>
      {/if}

      {#if preview}
        <div class="ie-summary glass-surface-dense">
          <div class="ie-summary-counts">
            <Badge>{preview.format}</Badge>
            <span>Total: {preview.candidates.length}</span>
            <span>New: {preview.newCount}</span>
            <span>Duplicates: {preview.duplicateCount}</span>
          </div>
          <label class="ie-check">
            <input type="checkbox" bind:checked={skipDuplicates} />
            <span>Skip duplicate items ({preview.duplicateCount})</span>
          </label>
        </div>

        <div class="ie-preview-list">
          {#each preview.candidates.slice(0, 25) as cand (cand.index)}
            <div class="ie-preview-row">
              <div>
                <strong>{cand.payload.name}</strong>
                {#if cand.payload.username}
                  <span class="ie-muted"> ({cand.payload.username})</span>
                {/if}
                {#if cand.duplicateReason}
                  <div class="ie-muted">{cand.duplicateReason}</div>
                {/if}
              </div>
              <Badge tone={cand.isDuplicate ? 'warning' : 'good'}>
                {cand.isDuplicate ? 'Duplicate' : 'New'}
              </Badge>
            </div>
          {/each}
          {#if preview.candidates.length > 25}
            <p class="ie-muted">Showing first 25 of {preview.candidates.length} items.</p>
          {/if}
        </div>

        <div class="glass-action-row" style="justify-content: flex-end; gap: var(--glass-space-2);">
          <Button variant="secondary" onclick={onclose}>Cancel</Button>
          <Button onclick={confirmImport} disabled={importing || offline}>
            {importing ? 'Importing...' : `Import ${skipDuplicates ? preview.newCount : preview.candidates.length} item(s)`}
          </Button>
        </div>
      {/if}
    {:else}
      <div class="ie-section glass-surface-dense">
        <h3 class="ie-heading">Encrypted Ruru JSON export (recommended)</h3>
        <p class="ie-muted">All items are encrypted in your browser with the password below before the file is saved.</p>
        <Input
          id="vault-export-enc-pw"
          label="Export password (at least 12 characters)"
          type="password"
          bind:value={exportPassword}
        />
        <Input
          id="vault-export-enc-confirm"
          label="Confirm export password"
          type="password"
          bind:value={exportPasswordConfirm}
        />
        <div class="glass-action-row" style="justify-content: flex-end;">
          <Button onclick={handleEncryptedExport} disabled={exporting || items.length === 0}>
            {exporting ? 'Encrypting...' : 'Download encrypted export'}
          </Button>
        </div>
      </div>

      <div class="ie-section glass-surface-dense">
        <h3 class="ie-heading">Unencrypted Ruru JSON export</h3>
        <div class="glass-notice glass-notice--warning" role="alert">
          Plaintext export is not encrypted. Anyone who opens the file can read every password, note, card and authenticator secret. Requires your master password and passkey verification.
        </div>
        <Input
          id="vault-export-plain-mpw"
          label="Confirm master password"
          type="password"
          bind:value={plainMasterPassword}
        />
        <label class="ie-check">
          <input type="checkbox" bind:checked={plainWarningAck} />
          <span>I understand this file will contain unencrypted passwords.</span>
        </label>
        <div class="glass-action-row" style="justify-content: flex-end;">
          <Button
            variant="danger"
            onclick={handlePlainExport}
            disabled={exporting || offline || items.length === 0}
          >
            {exporting ? 'Verifying...' : 'Verify passkey and download plain export'}
          </Button>
        </div>
      </div>
    {/if}
  </div>
</Modal>

<style>
  .ie-stack {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-4);
  }
  .ie-field {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-1);
  }
  .ie-label {
    font-size: var(--glass-type-sm);
    font-weight: var(--glass-weight-medium);
    color: var(--glass-text-primary);
  }
  .ie-select {
    padding: var(--glass-space-2) var(--glass-space-3);
    border-radius: var(--glass-radius-sm);
    background: var(--glass-surface-fill);
    color: var(--glass-text-primary);
    border: 1px solid var(--glass-border-subtle);
    font-size: var(--glass-type-sm);
  }
  .ie-row {
    display: flex;
    gap: var(--glass-space-2);
    align-items: flex-end;
  }
  .ie-muted {
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
    margin: 0;
  }
  .ie-summary {
    padding: var(--glass-space-3);
    border-radius: var(--glass-radius-md);
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-2);
  }
  .ie-summary-counts {
    display: flex;
    flex-wrap: wrap;
    gap: var(--glass-space-3);
    align-items: center;
    font-size: var(--glass-type-sm);
  }
  .ie-check {
    display: flex;
    align-items: center;
    gap: var(--glass-space-2);
    font-size: var(--glass-type-sm);
    cursor: pointer;
  }
  .ie-preview-list {
    max-height: 220px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-2);
  }
  .ie-preview-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: var(--glass-space-2);
    padding: var(--glass-space-2) var(--glass-space-3);
    border-radius: var(--glass-radius-sm);
    background: var(--glass-surface-fill);
    font-size: var(--glass-type-sm);
  }
  .ie-section {
    padding: var(--glass-space-4);
    border-radius: var(--glass-radius-md);
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-3);
  }
  .ie-heading {
    margin: 0;
    font-size: var(--glass-type-md);
    font-weight: var(--glass-weight-semibold);
  }
</style>
