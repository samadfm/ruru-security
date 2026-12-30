<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount, onDestroy } from 'svelte';
  import {
    ruruApi,
    performPasskeyStepUp,
    type ApiVaultHeader,
    type ApiVaultItem,
    type ApiClient,
    type AuthMeResponse,
    type ApiClientVaultMember,
    type ApiVaultItemSyncEntry,
  } from '../lib/api';
  import { Button, Modal, Card, Badge, Skeleton, EmptyState, Tabs, Input, Spinner } from '../lib/ui';
  import VaultHealthPanel from '../components/VaultHealthPanel.svelte';
  import VaultGeneratorModal from '../components/VaultGeneratorModal.svelte';
  import VaultItemModal from '../components/VaultItemModal.svelte';
  import VaultImportExportModal from '../components/VaultImportExportModal.svelte';
  import {
    createPersonalVaultCrypto,
    decryptVaultItem,
    encryptVaultItem,
    MIN_MASTER_PASSWORD_LENGTH,
    unlockVaultWithMasterPassword,
    unlockVaultWithRecoveryKey,
    zeroBytes,
    type DecryptedVaultItem,
    type VaultItemKind,
    type VaultItemPayload,
  } from '../lib/vault/crypto';
  import { generateTotp } from '../lib/vault/totp';
  import { cancelClipboardClearTimer, copySecretWithAutoClear } from '../lib/vault/clipboard';
  import {
    listEncryptedVaultSnapshots,
    loadEncryptedVaultSnapshot,
    saveEncryptedVaultSnapshot,
  } from '../lib/vault/offlineCache';

  interface Props {
    readonly currentAdmin: AuthMeResponse['admin'];
    readonly clients: ApiClient[];
    readonly selectedClientId: string;
    readonly onClientChange: (clientId: string) => Promise<void>;
  }

  let { currentAdmin: _currentAdmin, clients, selectedClientId: _selectedClientId, onClientChange: _onClientChange }: Props = $props();

  let loading = $state(true);
  let vaultHeaders = $state<ApiVaultHeader[]>([]);
  let rawVaultItems = $state<ApiVaultItem[]>([]);
  let decryptedItems = $state<DecryptedVaultItem[]>([]);
  let selectedVaultHeaderId = $state<string>('');
  let selectedItemId = $state<string>('');
  let errorMsg = $state('');
  let statusMsg = $state('');
  let activeTab = $state<'personal' | 'shared'>('personal');
  let offlineMode = $state(false);
  let lastSyncedAt = $state('');

  // Lock & key state (VEK held in memory only, zeroed on lock, tab hide, idle)
  let unlockedVek = $state<Uint8Array | null>(null);
  let unlockPassword = $state('');
  let unlockRecoveryKey = $state('');
  let useRecoveryUnlock = $state(false);
  let unlocking = $state(false);
  let autoLockMinutes = $state(15);
  let autoLockTimer: ReturnType<typeof setTimeout> | null = null;

  // Filters and search
  let viewSection = $state<'all' | 'favourites' | 'trash' | 'folder'>('all');
  let activeFolder = $state('');
  let typeFilter = $state<'all' | VaultItemKind>('all');
  let searchQuery = $state('');

  // Item detail view state
  let revealPassword = $state(false);
  let revealCardNumber = $state(false);
  let revealCardCvv = $state(false);
  let revealTotpSecret = $state(false);
  let liveTotpCode = $state('');
  let liveTotpRemaining = $state(0);
  let totpInterval: ReturnType<typeof setInterval> | null = null;

  // Modals
  let showCreateVault = $state(false);
  let createMasterPw = $state('');
  let createConfirmPw = $state('');
  let creatingVault = $state(false);
  let createdRecoveryKeyOnce = $state('');

  let showItemModal = $state(false);
  let itemModalMode = $state<'add' | 'edit'>('add');
  let editingItem = $state<DecryptedVaultItem | null>(null);
  let savingItem = $state(false);

  let showGeneratorModal = $state(false);
  let generatorCallback = $state<((value: string) => void) | undefined>(undefined);

  let showImportExportModal = $state(false);

  let confirmPermanentDeleteItem = $state<DecryptedVaultItem | null>(null);
  let deletingPermanent = $state(false);

  // Client vault member management
  let vaultMembers = $state<ApiClientVaultMember[]>([]);
  let showMemberManagement = $state(false);
  let removingMemberId = $state<string | null>(null);
  let rotatingCVK = $state(false);
  let showHealthPanel = $state(false);

  const selectedVault = $derived(vaultHeaders.find((v) => v.id === selectedVaultHeaderId));
  const isSharedVault = $derived(Boolean(selectedVault?.client_id));
  const selectedVaultType = $derived<'personal' | 'client'>(isSharedVault ? 'client' : 'personal');
  const isUnlocked = $derived(unlockedVek !== null);

  const activeItems = $derived(decryptedItems.filter((item) => !item.deleted_at));
  const trashedItems = $derived(decryptedItems.filter((item) => Boolean(item.deleted_at)));
  const favouriteItems = $derived(activeItems.filter((item) => item.payload.favourite === true));

  const folders = $derived.by(() => {
    const counts: Record<string, number> = {};
    for (const item of activeItems) {
      const f = item.payload.folder?.trim();
      if (f) {
        counts[f] = (counts[f] ?? 0) + 1;
      }
    }
    return Object.entries(counts)
      .map(([name, count]) => ({ name, count }))
      .sort((a, b) => a.name.localeCompare(b.name));
  });

  const visibleItems = $derived.by(() => {
    let base: DecryptedVaultItem[];
    if (viewSection === 'trash') {
      base = trashedItems;
    } else if (viewSection === 'favourites') {
      base = favouriteItems;
    } else if (viewSection === 'folder') {
      base = activeItems.filter((i) => (i.payload.folder?.trim() ?? '') === activeFolder);
    } else {
      base = activeItems;
    }
    if (typeFilter !== 'all') {
      base = base.filter((i) => i.type === typeFilter);
    }
    const q = searchQuery.trim().toLowerCase();
    if (!q) return base;
    return base.filter((item) => {
      const p = item.payload;
      return (
        p.name.toLowerCase().includes(q) ||
        (p.username ?? '').toLowerCase().includes(q) ||
        (p.url ?? '').toLowerCase().includes(q) ||
        (p.folder ?? '').toLowerCase().includes(q) ||
        (p.notes ?? '').toLowerCase().includes(q)
      );
    });
  });

  const selectedItem = $derived(decryptedItems.find((i) => i.id === selectedItemId) ?? null);

  const healthItems = $derived(
    activeItems
      .filter((item) => item.type === 'password' && Boolean(item.payload.password))
      .map((item) => ({
        id: item.payload.name || item.id,
        password: item.payload.password ?? '',
        updatedAt: item.updated_at,
      })),
  );

  function lockVault(reason?: string): void {
    if (unlockedVek) {
      zeroBytes(unlockedVek);
      unlockedVek = null;
    }
    decryptedItems = [];
    selectedItemId = '';
    unlockPassword = '';
    unlockRecoveryKey = '';
    revealPassword = false;
    revealCardNumber = false;
    revealCardCvv = false;
    revealTotpSecret = false;
    liveTotpCode = '';
    liveTotpRemaining = 0;
    if (autoLockTimer) {
      clearTimeout(autoLockTimer);
      autoLockTimer = null;
    }
    cancelClipboardClearTimer();
    if (reason) {
      statusMsg = reason;
    }
  }

  function resetAutoLockTimer(): void {
    if (autoLockTimer) {
      clearTimeout(autoLockTimer);
      autoLockTimer = null;
    }
    if (!unlockedVek) return;
    const ms = Math.max(1, autoLockMinutes) * 60_000;
    autoLockTimer = setTimeout(() => {
      lockVault('Vault locked automatically after inactivity.');
    }, ms);
  }

  function handleVisibilityChange(): void {
    if (document.visibilityState === 'hidden' && unlockedVek) {
      lockVault('Vault locked when tab was hidden.');
    }
  }

  function handleNetworkChange(): void {
    if (typeof navigator !== 'undefined' && !navigator.onLine) {
      offlineMode = true;
    } else {
      offlineMode = false;
      void loadVaultHeaders();
    }
  }

  function handleUserActivity(): void {
    if (unlockedVek) {
      resetAutoLockTimer();
    }
  }

  async function refreshLiveTotp(): Promise<void> {
    const secret = selectedItem?.payload.totp_secret?.trim();
    if (!secret || !unlockedVek) {
      liveTotpCode = '';
      liveTotpRemaining = 0;
      return;
    }
    try {
      const res = await generateTotp(secret);
      liveTotpCode = res.code;
      liveTotpRemaining = res.remainingSeconds;
    } catch {
      liveTotpCode = '';
      liveTotpRemaining = 0;
    }
  }

  $effect(() => {
    const _id = selectedItem?.id;
    const _sec = selectedItem?.payload.totp_secret;
    revealPassword = false;
    revealCardNumber = false;
    revealCardCvv = false;
    revealTotpSecret = false;
    void refreshLiveTotp();
    return () => {
      void _id;
      void _sec;
    };
  });

  async function loadVaultHeaders(): Promise<void> {
    loading = true;
    errorMsg = '';
    try {
      const res = await ruruApi.listVaultHeaders();
      const personal: ApiVaultHeader[] = res.personal ?? [];
      const client: ApiVaultHeader[] = res.client ?? [];
      vaultHeaders = [...personal, ...client];
      offlineMode = false;
      if (vaultHeaders.length > 0 && !selectedVaultHeaderId) {
        selectedVaultHeaderId = vaultHeaders[0]!.id;
        await loadVaultItems(selectedVaultHeaderId);
      }
    } catch (err) {
      // Fallback to encrypted offline snapshots if server is unreachable.
      const cached = await listEncryptedVaultSnapshots();
      if (cached.length > 0) {
        offlineMode = true;
        vaultHeaders = cached.map((s) => s.header);
        lastSyncedAt = cached[0]!.syncedAt;
        if (!selectedVaultHeaderId) {
          selectedVaultHeaderId = vaultHeaders[0]!.id;
          rawVaultItems = [...cached[0]!.items];
        }
      } else {
        errorMsg = err instanceof Error ? err.message : 'Unable to load vaults.';
      }
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    if (typeof navigator !== 'undefined' && !navigator.onLine) {
      offlineMode = true;
    }
    void loadVaultHeaders();
    document.addEventListener('visibilitychange', handleVisibilityChange);
    window.addEventListener('online', handleNetworkChange);
    window.addEventListener('offline', handleNetworkChange);
    window.addEventListener('keydown', handleUserActivity);
    window.addEventListener('pointerdown', handleUserActivity);
    totpInterval = setInterval(() => {
      void refreshLiveTotp();
    }, 1000);
  });

  onDestroy(() => {
    lockVault();
    document.removeEventListener('visibilitychange', handleVisibilityChange);
    window.removeEventListener('online', handleNetworkChange);
    window.removeEventListener('offline', handleNetworkChange);
    window.removeEventListener('keydown', handleUserActivity);
    window.removeEventListener('pointerdown', handleUserActivity);
    if (totpInterval) {
      clearInterval(totpInterval);
      totpInterval = null;
    }
  });

  async function decryptRawItems(vek: Uint8Array, items: readonly ApiVaultItem[]): Promise<DecryptedVaultItem[]> {
    const out: DecryptedVaultItem[] = [];
    for (const raw of items) {
      try {
        const payload = await decryptVaultItem(
          vek,
          raw.tenant_id,
          raw.client_id ?? '',
          raw.id,
          raw.ciphertext,
          raw.nonce,
          raw.wrapped_key,
        );
        const kind: VaultItemKind =
          raw.type === 'note' || raw.type === 'card' || raw.type === 'identity'
            ? raw.type
            : 'password';
        out.push({
          id: raw.id,
          tenant_id: raw.tenant_id,
          client_id: raw.client_id ?? '',
          vault_header_id: raw.vault_header_id,
          type: kind,
          payload,
          sync_version: raw.sync_version,
          deleted_at: raw.deleted_at,
          created_at: raw.created_at,
          updated_at: raw.updated_at,
        });
      } catch {
        // Skip items that fail AAD or decryption verification.
      }
    }
    return out;
  }

  async function loadVaultItems(vaultHeaderId: string): Promise<void> {
    const header = vaultHeaders.find((v) => v.id === vaultHeaderId);
    const vType: 'personal' | 'client' = header?.client_id ? 'client' : 'personal';
    errorMsg = '';
    try {
      const res = await ruruApi.listVaultItems(vaultHeaderId, vType, true);
      rawVaultItems = res.items ?? [];
      offlineMode = false;
      const nowIso = new Date().toISOString();
      lastSyncedAt = nowIso;
      if (header) {
        await saveEncryptedVaultSnapshot(header, rawVaultItems, nowIso);
      }
      if (unlockedVek) {
        decryptedItems = await decryptRawItems(unlockedVek, rawVaultItems);
      }
      if (vType === 'client') {
        await loadVaultMembers();
      }
    } catch (err) {
      const cached = await loadEncryptedVaultSnapshot(vaultHeaderId);
      if (cached) {
        offlineMode = true;
        rawVaultItems = [...cached.items];
        lastSyncedAt = cached.syncedAt;
        if (unlockedVek) {
          decryptedItems = await decryptRawItems(unlockedVek, rawVaultItems);
        }
      } else {
        errorMsg = err instanceof Error ? err.message : 'Unable to load vault items.';
      }
    }
  }

  async function handleSelectVault(vault: ApiVaultHeader): Promise<void> {
    if (selectedVaultHeaderId !== vault.id) {
      lockVault();
      selectedVaultHeaderId = vault.id;
      viewSection = 'all';
      activeFolder = '';
      searchQuery = '';
      await loadVaultItems(vault.id);
    }
  }

  async function handleUnlockSubmit(e: SubmitEvent): Promise<void> {
    e.preventDefault();
    if (!selectedVault) return;
    errorMsg = '';
    statusMsg = '';
    unlocking = true;
    try {
      let vek: Uint8Array;
      if (useRecoveryUnlock) {
        vek = await unlockVaultWithRecoveryKey(selectedVault, unlockRecoveryKey);
        if (!offlineMode) {
          void ruruApi.auditRecoveryUse(selectedVault.id, selectedVaultType).catch(() => {});
        }
      } else {
        vek = await unlockVaultWithMasterPassword(selectedVault, unlockPassword);
      }
      unlockedVek = vek;
      unlockPassword = '';
      unlockRecoveryKey = '';
      decryptedItems = await decryptRawItems(vek, rawVaultItems);
      resetAutoLockTimer();
      statusMsg = offlineMode ? 'Vault unlocked in Offline read only mode.' : 'Vault unlocked.';
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Unable to unlock vault.';
    } finally {
      unlocking = false;
    }
  }

  async function handleCreatePersonalVault(e: SubmitEvent): Promise<void> {
    e.preventDefault();
    errorMsg = '';
    statusMsg = '';
    if (createMasterPw.length < MIN_MASTER_PASSWORD_LENGTH) {
      errorMsg = `Master password must be at least ${MIN_MASTER_PASSWORD_LENGTH} characters.`;
      return;
    }
    if (createMasterPw !== createConfirmPw) {
      errorMsg = 'Master password and confirmation do not match.';
      return;
    }
    creatingVault = true;
    try {
      const bundle = await createPersonalVaultCrypto(createMasterPw, `console-${crypto.randomUUID()}`);
      const created = await ruruApi.createVaultHeader(bundle.payload);
      vaultHeaders = [created, ...vaultHeaders];
      selectedVaultHeaderId = created.id;
      unlockedVek = bundle.vek;
      decryptedItems = [];
      rawVaultItems = [];
      createdRecoveryKeyOnce = bundle.recoveryKeyFormatted;
      createMasterPw = '';
      createConfirmPw = '';
      resetAutoLockTimer();
      await saveEncryptedVaultSnapshot(created, [], new Date().toISOString());
      statusMsg = 'Personal vault created. Save your recovery key now.';
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Unable to create vault.';
    } finally {
      creatingVault = false;
    }
  }

  async function persistItemSync(entries: ApiVaultItemSyncEntry[]): Promise<void> {
    if (!selectedVault || !unlockedVek) return;
    await ruruApi.syncVault({
      vault_header_id: selectedVault.id,
      vault_type: selectedVaultType,
      since_version: 0,
      items: entries,
    });
    await loadVaultItems(selectedVault.id);
  }

  async function handleSaveItem(type: VaultItemKind, payload: VaultItemPayload): Promise<void> {
    if (!selectedVault || !unlockedVek || offlineMode) return;
    savingItem = true;
    errorMsg = '';
    try {
      const nowIso = new Date().toISOString();
      const itemId = itemModalMode === 'edit' && editingItem ? editingItem.id : crypto.randomUUID();
      const nextVersion = itemModalMode === 'edit' && editingItem ? editingItem.sync_version + 1 : 1;
      const clientId = selectedVault.client_id ?? '';
      const encrypted = await encryptVaultItem(
        unlockedVek,
        selectedVault.tenant_id,
        clientId,
        itemId,
        payload,
      );
      await persistItemSync([
        {
          id: itemId,
          client_id: clientId,
          vault_header_id: selectedVault.id,
          type,
          ciphertext: encrypted.ciphertext,
          nonce: encrypted.nonce,
          wrapped_key: encrypted.wrapped_key,
          aad_version: encrypted.aad_version,
          sync_version: nextVersion,
          created_at: itemModalMode === 'edit' && editingItem ? editingItem.created_at : nowIso,
          updated_at: nowIso,
        },
      ]);
      showItemModal = false;
      editingItem = null;
      selectedItemId = itemId;
      statusMsg = itemModalMode === 'edit' ? 'Vault item updated.' : 'Vault item saved.';
    } finally {
      savingItem = false;
    }
  }

  async function handleToggleFavourite(item: DecryptedVaultItem): Promise<void> {
    if (!selectedVault || !unlockedVek || offlineMode || item.deleted_at) return;
    const updatedPayload: VaultItemPayload = {
      ...item.payload,
      favourite: !item.payload.favourite,
    };
    const nowIso = new Date().toISOString();
    const encrypted = await encryptVaultItem(
      unlockedVek,
      selectedVault.tenant_id,
      item.client_id,
      item.id,
      updatedPayload,
    );
    await persistItemSync([
      {
        id: item.id,
        client_id: item.client_id,
        vault_header_id: selectedVault.id,
        type: item.type,
        ciphertext: encrypted.ciphertext,
        nonce: encrypted.nonce,
        wrapped_key: encrypted.wrapped_key,
        aad_version: encrypted.aad_version,
        sync_version: item.sync_version + 1,
        created_at: item.created_at,
        updated_at: nowIso,
      },
    ]);
  }

  async function handleMoveToTrash(item: DecryptedVaultItem): Promise<void> {
    if (!selectedVault || offlineMode) return;
    errorMsg = '';
    try {
      await ruruApi.deleteVaultItem(item.id, selectedVault.id, selectedVaultType, false);
      selectedItemId = '';
      await loadVaultItems(selectedVault.id);
      statusMsg = 'Item moved to Trash.';
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Unable to move item to Trash.';
    }
  }

  async function handleRestoreItem(item: DecryptedVaultItem): Promise<void> {
    if (!selectedVault || !unlockedVek || offlineMode) return;
    errorMsg = '';
    try {
      const nowIso = new Date().toISOString();
      const encrypted = await encryptVaultItem(
        unlockedVek,
        selectedVault.tenant_id,
        item.client_id,
        item.id,
        item.payload,
      );
      await persistItemSync([
        {
          id: item.id,
          client_id: item.client_id,
          vault_header_id: selectedVault.id,
          type: item.type,
          ciphertext: encrypted.ciphertext,
          nonce: encrypted.nonce,
          wrapped_key: encrypted.wrapped_key,
          aad_version: encrypted.aad_version,
          sync_version: item.sync_version + 1,
          created_at: item.created_at,
          updated_at: nowIso,
        },
      ]);
      statusMsg = 'Item restored from Trash.';
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Unable to restore item.';
    }
  }

  async function handleConfirmPermanentDelete(): Promise<void> {
    if (!selectedVault || !confirmPermanentDeleteItem || offlineMode) return;
    deletingPermanent = true;
    errorMsg = '';
    try {
      await ruruApi.deleteVaultItem(
        confirmPermanentDeleteItem.id,
        selectedVault.id,
        selectedVaultType,
        true,
      );
      if (selectedItemId === confirmPermanentDeleteItem.id) {
        selectedItemId = '';
      }
      confirmPermanentDeleteItem = null;
      await loadVaultItems(selectedVault.id);
      statusMsg = 'Item permanently deleted.';
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Unable to permanently delete item.';
    } finally {
      deletingPermanent = false;
    }
  }

  async function handleImportItems(
    entries: ReadonlyArray<{ readonly type: VaultItemKind; readonly payload: VaultItemPayload }>,
  ): Promise<void> {
    if (!selectedVault || !unlockedVek || offlineMode) return;
    const nowIso = new Date().toISOString();
    const clientId = selectedVault.client_id ?? '';
    const syncEntries: ApiVaultItemSyncEntry[] = [];
    for (const entry of entries) {
      const itemId = crypto.randomUUID();
      const encrypted = await encryptVaultItem(
        unlockedVek,
        selectedVault.tenant_id,
        clientId,
        itemId,
        entry.payload,
      );
      syncEntries.push({
        id: itemId,
        client_id: clientId,
        vault_header_id: selectedVault.id,
        type: entry.type,
        ciphertext: encrypted.ciphertext,
        nonce: encrypted.nonce,
        wrapped_key: encrypted.wrapped_key,
        aad_version: encrypted.aad_version,
        sync_version: 1,
        created_at: nowIso,
        updated_at: nowIso,
      });
    }
    await persistItemSync(syncEntries);
  }

  async function copyField(label: string, value: string | undefined): Promise<void> {
    if (!value) return;
    const ok = await copySecretWithAutoClear(value, 30_000, () => {
      statusMsg = 'Clipboard cleared.';
    });
    statusMsg = ok
      ? `${label} copied. Clipboard clears in 30 seconds.`
      : 'Clipboard access is unavailable.';
  }

  function openGenerator(callback?: (pw: string) => void): void {
    generatorCallback = callback;
    showGeneratorModal = true;
  }

  function handleTabChange(tabId: string): void {
    activeTab = tabId as 'personal' | 'shared';
  }

  function getVaultTypeLabel(vault: ApiVaultHeader): string {
    return vault.client_id ? 'Shared' : 'Personal';
  }

  function getItemTypeLabel(type: string): string {
    const labels: Record<string, string> = {
      password: 'Login',
      note: 'Secure note',
      card: 'Card',
      identity: 'Identity',
      totp: 'TOTP',
    };
    return labels[type] ?? type;
  }

  function formatDate(dateStr: string): string {
    if (!dateStr) return '';
    return new Date(dateStr).toLocaleString();
  }

  function filteredVaults(): ApiVaultHeader[] {
    if (activeTab === 'personal') {
      return vaultHeaders.filter((v) => !v.client_id);
    }
    return vaultHeaders.filter((v) => Boolean(v.client_id));
  }

  function clientNameFor(vault: ApiVaultHeader): string {
    if (!vault.client_id) return 'Personal vault';
    const client = clients.find((c) => c.id === vault.client_id);
    return `Shared: ${client?.name ?? vault.client_id}`;
  }

  async function loadVaultMembers(): Promise<void> {
    if (!selectedVaultHeaderId || !isSharedVault) return;
    try {
      const res = await ruruApi.listClientVaultMembers(selectedVaultHeaderId);
      vaultMembers = res.members ?? [];
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Unable to load vault members.';
    }
  }

  async function handleRemoveMember(memberId: string): Promise<void> {
    if (!selectedVaultHeaderId) return;
    errorMsg = '';
    statusMsg = '';
    removingMemberId = memberId;
    try {
      const stepup = await performPasskeyStepUp('vault.client.member_remove', {
        client_vault_id: selectedVaultHeaderId,
        removed_user_id: memberId,
      });
      await ruruApi.removeClientVaultMember(selectedVaultHeaderId, memberId, stepup);
      statusMsg = 'Member removed. CVK rotation required to complete removal.';
      removingMemberId = null;
      await loadVaultMembers();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Failed to remove member.';
      removingMemberId = null;
    }
  }

  async function handleRotateCVK(): Promise<void> {
    if (!selectedVaultHeaderId) return;
    errorMsg = '';
    statusMsg = '';
    rotatingCVK = true;
    try {
      statusMsg = 'CVK rotation must be performed by the removing admin using the Ruru tray app or browser extension. The admin decrypts the CVK, generates a new one, re-encrypts all items, wraps the new CVK for each remaining member, and submits the rotation bundle.';
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Failed to rotate CVK.';
    } finally {
      rotatingCVK = false;
    }
  }
</script>

<div class="glass-content">
  {#if offlineMode}
    <div class="glass-notice glass-notice--warning vault-offline-banner" role="status">
      <Badge tone="warning">Offline</Badge>
      <span>Offline mode: showing already synced encrypted items for read only access. {lastSyncedAt ? `Last synced ${formatDate(lastSyncedAt)}.` : ''}</span>
    </div>
  {/if}
  {#if errorMsg}
    <div class="glass-notice glass-notice--warning" role="alert">{errorMsg}</div>
  {/if}
  {#if statusMsg}
    <div class="glass-notice glass-notice--success" role="status">{statusMsg}</div>
  {/if}

  <Card heading="Password Vault" subheading="All encryption stays on your device. The server stores only ciphertext and never sees your master password or items.">
    <div class="vault-topbar">
      <div class="glass-action-row">
        <Button variant="secondary" onclick={() => { showCreateVault = true; createdRecoveryKeyOnce = ''; }} disabled={offlineMode}>
          New vault
        </Button>
        <Button variant="secondary" onclick={() => openGenerator()}>
          Password generator
        </Button>
      </div>
      {#if selectedVault && isUnlocked}
        <div class="glass-action-row vault-lock-controls">
          <label for="vault-autolock-select" class="vault-autolock-label">Auto lock</label>
          <select
            id="vault-autolock-select"
            class="vault-select"
            bind:value={autoLockMinutes}
            onchange={resetAutoLockTimer}
          >
            <option value={1}>1 minute</option>
            <option value={5}>5 minutes</option>
            <option value={15}>15 minutes</option>
            <option value={30}>30 minutes</option>
            <option value={60}>60 minutes</option>
          </select>
          <Button variant="secondary" onclick={() => lockVault('Vault locked.')}>Lock now</Button>
        </div>
      {/if}
    </div>

    {#if loading && vaultHeaders.length === 0}
      <div aria-busy="true">
        <Skeleton lines={3} label="Loading vaults" />
      </div>
    {:else if vaultHeaders.length === 0}
      <EmptyState title="No vaults yet" detail="Personal vault is your own store for passwords and notes on your device. Only you can open it. Shared vault for a Client lets your team share passwords and notes. A Client admin adds members who can open it.">
        {#snippet action()}
          <Button onclick={() => { showCreateVault = true; createdRecoveryKeyOnce = ''; }} disabled={offlineMode}>
            Create vault
          </Button>
        {/snippet}
      </EmptyState>
    {:else}
      <Tabs
        tabs={[
          { id: 'personal', label: 'Personal' },
          { id: 'shared', label: 'Shared' },
        ]}
        active={activeTab}
        onchange={handleTabChange}
      />

      {#if filteredVaults().length === 0}
        <EmptyState
          title={activeTab === 'personal' ? 'No personal vault yet' : 'No shared vaults yet'}
          detail={activeTab === 'personal'
            ? 'Create a Personal vault to store your logins, secure notes, cards and identities.'
            : 'Shared vaults appear here when a Shared vault is created for your team.'}
        />
      {:else}
        <div class="vault-list">
          {#each filteredVaults() as vault (vault.id)}
            <button
              type="button"
              class="vault-selector-card glass-surface-dense {selectedVaultHeaderId === vault.id ? 'vault-selector-card--active' : ''}"
              onclick={() => void handleSelectVault(vault)}
            >
              <div class="vault-info">
                <div class="vault-name-row">
                  <span class="vault-name">{clientNameFor(vault)}</span>
                  <Badge>{getVaultTypeLabel(vault)}</Badge>
                  {#if selectedVaultHeaderId === vault.id}
                    <Badge tone={isUnlocked ? 'good' : 'warning'}>
                      {isUnlocked ? 'Unlocked' : 'Locked'}
                    </Badge>
                  {/if}
                </div>
                <div class="vault-meta">
                  <span>Items: {vault.item_count ?? 0}</span>
                  <span>Last sync: {formatDate(vault.updated_at)}</span>
                </div>
              </div>
            </button>
          {/each}
        </div>
      {/if}
    {/if}
  </Card>

  {#if selectedVault}
    {#if !isUnlocked}
      <Card heading="Unlock vault" subheading="Enter your master password to decrypt items in this browser. Your password is never sent to the server.">
        <form class="vault-unlock-form" onsubmit={handleUnlockSubmit}>
          {#if !useRecoveryUnlock}
            <Input
              id="vault-unlock-master-pw"
              label="Master password"
              type="password"
              bind:value={unlockPassword}
              required
            />
          {:else}
            <Input
              id="vault-unlock-recovery"
              label="Recovery key"
              bind:value={unlockRecoveryKey}
              placeholder="XXXX-XXXX-XXXX-..."
              required
            />
          {/if}
          {#if unlocking}
            <div class="glass-notice glass-notice--info vault-unlocking-state" role="status" aria-live="polite">
              <Spinner size="sm" label="Unlocking vault" />
              <span>Unlocking vault with Argon2id in background worker...</span>
            </div>
          {/if}
          <div class="glass-action-row">
            <Button type="submit" disabled={unlocking}>
              {unlocking ? 'Unlocking...' : 'Unlock vault'}
            </Button>
            <Button
              variant="secondary"
              onclick={() => {
                useRecoveryUnlock = !useRecoveryUnlock;
                errorMsg = '';
              }}
            >
              {useRecoveryUnlock ? 'Use master password instead' : 'Unlock with recovery key'}
            </Button>
          </div>
        </form>
      </Card>
    {:else}
      <Card heading="Vault Items">
        <div class="vault-toolbar">
          <div class="vault-search-wrap">
            <label for="vault-search-input" class="glass-visually-hidden">Search vault items</label>
            <input
              id="vault-search-input"
              type="search"
              class="vault-input"
              bind:value={searchQuery}
              placeholder="Search name, username, website, folder or notes"
            />
          </div>
          <div class="glass-action-row">
            <label for="vault-type-filter" class="glass-visually-hidden">Filter by item type</label>
            <select id="vault-type-filter" class="vault-select" bind:value={typeFilter}>
              <option value="all">All types</option>
              <option value="password">Logins</option>
              <option value="note">Secure notes</option>
              <option value="card">Cards</option>
              <option value="identity">Identities</option>
            </select>
            <Button
              onclick={() => {
                itemModalMode = 'add';
                editingItem = null;
                showItemModal = true;
              }}
              disabled={offlineMode}
            >
              Add item
            </Button>
            <Button variant="secondary" onclick={() => { showImportExportModal = true; }}>
              Import / Export
            </Button>
            <Button variant="secondary" onclick={() => { showHealthPanel = !showHealthPanel; }}>
              {showHealthPanel ? 'Hide password health' : 'Password health'}
            </Button>
          </div>
        </div>

        <div class="vault-workspace">
          <nav class="vault-rail glass-surface-dense" aria-label="Vault folders and filters">
            <button
              type="button"
              class="vault-rail-btn {viewSection === 'all' ? 'vault-rail-btn--active' : ''}"
              onclick={() => { viewSection = 'all'; activeFolder = ''; }}
            >
              <span>All items</span>
              <Badge>{activeItems.length}</Badge>
            </button>
            <button
              type="button"
              class="vault-rail-btn {viewSection === 'favourites' ? 'vault-rail-btn--active' : ''}"
              onclick={() => { viewSection = 'favourites'; activeFolder = ''; }}
            >
              <span>Favourites</span>
              <Badge>{favouriteItems.length}</Badge>
            </button>
            <button
              type="button"
              class="vault-rail-btn {viewSection === 'trash' ? 'vault-rail-btn--active' : ''}"
              onclick={() => { viewSection = 'trash'; activeFolder = ''; }}
            >
              <span>Trash</span>
              <Badge>{trashedItems.length}</Badge>
            </button>

            <div class="vault-rail-heading">Folders</div>
            {#if folders.length === 0}
              <p class="vault-rail-empty">No folders yet. Set a folder when adding or editing an item.</p>
            {:else}
              {#each folders as f (f.name)}
                <button
                  type="button"
                  class="vault-rail-btn {viewSection === 'folder' && activeFolder === f.name ? 'vault-rail-btn--active' : ''}"
                  onclick={() => { viewSection = 'folder'; activeFolder = f.name; }}
                >
                  <span>{f.name}</span>
                  <Badge>{f.count}</Badge>
                </button>
              {/each}
            {/if}
          </nav>

          <div class="vault-items-col">
            {#if visibleItems.length === 0}
              <EmptyState
                title={viewSection === 'trash' ? 'Trash is empty' : 'No matching items'}
                detail={viewSection === 'trash'
                  ? 'Deleted items stay in Trash until you restore them or permanently delete them.'
                  : 'Add an item, import from Chrome, Edge, Firefox or Ruru JSON, or clear your search filter.'}
              />
            {:else}
              <ul class="vault-item-list" aria-label="Vault item list">
                {#each visibleItems as item (item.id)}
                  <li>
                    <div class="vault-item-row glass-surface-dense {selectedItemId === item.id ? 'vault-item-row--active' : ''}">
                      <button
                        type="button"
                        class="vault-item-select"
                        onclick={() => { selectedItemId = item.id; }}
                      >
                        <div class="vault-item-title-row">
                          <span class="vault-name">{item.payload.name}</span>
                          <Badge>{getItemTypeLabel(item.type)}</Badge>
                          {#if item.payload.folder}
                            <Badge>{item.payload.folder}</Badge>
                          {/if}
                        </div>
                        <div class="vault-meta">
                          {#if item.payload.username}
                            <span>{item.payload.username}</span>
                          {/if}
                          {#if item.payload.url}
                            <span>{item.payload.url}</span>
                          {/if}
                          <span>Updated {formatDate(item.updated_at)}</span>
                        </div>
                      </button>
                      {#if !item.deleted_at}
                        <button
                          type="button"
                          class="vault-fav-btn"
                          aria-label={item.payload.favourite ? 'Remove from favourites' : 'Add to favourites'}
                          disabled={offlineMode}
                          onclick={() => void handleToggleFavourite(item)}
                        >
                          {item.payload.favourite ? 'Starred' : 'Star'}
                        </button>
                      {/if}
                    </div>
                  </li>
                {/each}
              </ul>
            {/if}
          </div>

          <div class="vault-detail-col glass-surface-dense">
            {#if !selectedItem}
              <EmptyState title="Select an item" detail="Choose an item from the list to view details, reveal secrets, or copy values." />
            {:else}
              <div class="vault-detail-header">
                <div>
                  <h3 class="vault-detail-title">{selectedItem.payload.name}</h3>
                  <div class="vault-name-row">
                    <Badge>{getItemTypeLabel(selectedItem.type)}</Badge>
                    {#if selectedItem.payload.folder}
                      <Badge>{selectedItem.payload.folder}</Badge>
                    {/if}
                    {#if selectedItem.payload.favourite}
                      <Badge tone="good">Favourite</Badge>
                    {/if}
                    {#if selectedItem.deleted_at}
                      <Badge tone="warning">In Trash</Badge>
                    {/if}
                  </div>
                </div>
                <div class="glass-action-row">
                  {#if !selectedItem.deleted_at}
                    <Button
                      variant="secondary"
                      disabled={offlineMode}
                      onclick={() => {
                        itemModalMode = 'edit';
                        editingItem = selectedItem;
                        showItemModal = true;
                      }}
                    >
                      Edit
                    </Button>
                    <Button
                      variant="danger"
                      disabled={offlineMode}
                      onclick={() => void handleMoveToTrash(selectedItem)}
                    >
                      Move to trash
                    </Button>
                  {:else}
                    <Button
                      variant="secondary"
                      disabled={offlineMode}
                      onclick={() => void handleRestoreItem(selectedItem)}
                    >
                      Restore
                    </Button>
                    <Button
                      variant="danger"
                      disabled={offlineMode}
                      onclick={() => { confirmPermanentDeleteItem = selectedItem; }}
                    >
                      Delete permanently
                    </Button>
                  {/if}
                </div>
              </div>

              {#if selectedItem.type === 'password'}
                {#if selectedItem.payload.username}
                  <div class="vault-field-row">
                    <div>
                      <div class="vault-field-label">Username</div>
                      <div class="vault-field-value">{selectedItem.payload.username}</div>
                    </div>
                    <Button variant="secondary" onclick={() => void copyField('Username', selectedItem.payload.username)}>Copy</Button>
                  </div>
                {/if}
                <div class="vault-field-row">
                  <div>
                    <div class="vault-field-label">Password</div>
                    <div class="vault-field-value vault-mono">
                      {revealPassword ? (selectedItem.payload.password || '(empty)') : '••••••••••••'}
                    </div>
                  </div>
                  <div class="glass-action-row">
                    <Button variant="secondary" onclick={() => { revealPassword = !revealPassword; }}>
                      {revealPassword ? 'Hide' : 'Show'}
                    </Button>
                    <Button variant="secondary" onclick={() => void copyField('Password', selectedItem.payload.password)}>Copy</Button>
                  </div>
                </div>
                {#if selectedItem.payload.url}
                  <div class="vault-field-row">
                    <div>
                      <div class="vault-field-label">Website</div>
                      <div class="vault-field-value">{selectedItem.payload.url}</div>
                    </div>
                    <Button variant="secondary" onclick={() => void copyField('Website', selectedItem.payload.url)}>Copy</Button>
                  </div>
                {/if}
                {#if selectedItem.payload.totp_secret}
                  <div class="vault-field-row">
                    <div>
                      <div class="vault-field-label">Authenticator code (TOTP)</div>
                      <div class="vault-field-value vault-mono">
                        {liveTotpCode || 'Invalid secret'}
                        {#if liveTotpRemaining > 0}
                          <span class="vault-meta"> ({liveTotpRemaining}s)</span>
                        {/if}
                      </div>
                      {#if revealTotpSecret}
                        <div class="vault-meta vault-mono">Secret: {selectedItem.payload.totp_secret}</div>
                      {/if}
                    </div>
                    <div class="glass-action-row">
                      <Button variant="secondary" onclick={() => { revealTotpSecret = !revealTotpSecret; }}>
                        {revealTotpSecret ? 'Hide secret' : 'Show secret'}
                      </Button>
                      <Button variant="secondary" onclick={() => void copyField('Authenticator code', liveTotpCode)} disabled={!liveTotpCode}>
                        Copy code
                      </Button>
                    </div>
                  </div>
                {/if}
              {:else if selectedItem.type === 'card' && selectedItem.payload.card}
                <div class="vault-field-row">
                  <div>
                    <div class="vault-field-label">Cardholder</div>
                    <div class="vault-field-value">{selectedItem.payload.card.cardholder_name || '(none)'}</div>
                  </div>
                  <Button variant="secondary" onclick={() => void copyField('Cardholder', selectedItem.payload.card?.cardholder_name)}>Copy</Button>
                </div>
                <div class="vault-field-row">
                  <div>
                    <div class="vault-field-label">Card number</div>
                    <div class="vault-field-value vault-mono">
                      {revealCardNumber ? selectedItem.payload.card.number : '•••• •••• •••• ' + selectedItem.payload.card.number.slice(-4)}
                    </div>
                  </div>
                  <div class="glass-action-row">
                    <Button variant="secondary" onclick={() => { revealCardNumber = !revealCardNumber; }}>
                      {revealCardNumber ? 'Hide' : 'Show'}
                    </Button>
                    <Button variant="secondary" onclick={() => void copyField('Card number', selectedItem.payload.card?.number)}>Copy</Button>
                  </div>
                </div>
                <div class="vault-field-row">
                  <div>
                    <div class="vault-field-label">Expiry</div>
                    <div class="vault-field-value">{selectedItem.payload.card.expiry || '(none)'}</div>
                  </div>
                </div>
                <div class="vault-field-row">
                  <div>
                    <div class="vault-field-label">Security code</div>
                    <div class="vault-field-value vault-mono">{revealCardCvv ? selectedItem.payload.card.cvv : '•••'}</div>
                  </div>
                  <div class="glass-action-row">
                    <Button variant="secondary" onclick={() => { revealCardCvv = !revealCardCvv; }}>
                      {revealCardCvv ? 'Hide' : 'Show'}
                    </Button>
                    <Button variant="secondary" onclick={() => void copyField('Security code', selectedItem.payload.card?.cvv)}>Copy</Button>
                  </div>
                </div>
              {:else if selectedItem.type === 'identity' && selectedItem.payload.identity}
                <div class="vault-field-row">
                  <div>
                    <div class="vault-field-label">Full name</div>
                    <div class="vault-field-value">{selectedItem.payload.identity.full_name || '(none)'}</div>
                  </div>
                  <Button variant="secondary" onclick={() => void copyField('Full name', selectedItem.payload.identity?.full_name)}>Copy</Button>
                </div>
                <div class="vault-field-row">
                  <div>
                    <div class="vault-field-label">Email</div>
                    <div class="vault-field-value">{selectedItem.payload.identity.email || '(none)'}</div>
                  </div>
                  <Button variant="secondary" onclick={() => void copyField('Email', selectedItem.payload.identity?.email)}>Copy</Button>
                </div>
                <div class="vault-field-row">
                  <div>
                    <div class="vault-field-label">Phone</div>
                    <div class="vault-field-value">{selectedItem.payload.identity.phone || '(none)'}</div>
                  </div>
                  <Button variant="secondary" onclick={() => void copyField('Phone', selectedItem.payload.identity?.phone)}>Copy</Button>
                </div>
                <div class="vault-field-row">
                  <div>
                    <div class="vault-field-label">Address</div>
                    <div class="vault-field-value">{selectedItem.payload.identity.address || '(none)'}</div>
                  </div>
                  <Button variant="secondary" onclick={() => void copyField('Address', selectedItem.payload.identity?.address)}>Copy</Button>
                </div>
              {/if}

              {#if selectedItem.payload.notes}
                <div class="vault-field-row">
                  <div>
                    <div class="vault-field-label">Notes</div>
                    <div class="vault-field-value vault-notes">{selectedItem.payload.notes}</div>
                  </div>
                  <Button variant="secondary" onclick={() => void copyField('Notes', selectedItem.payload.notes)}>Copy</Button>
                </div>
              {/if}
            {/if}
          </div>
        </div>

        {#if showHealthPanel}
          <div style="margin-top: var(--glass-space-4);">
            <VaultHealthPanel items={healthItems} />
          </div>
        {/if}
      </Card>
    {/if}
  {/if}

  {#if selectedVaultHeaderId && isSharedVault}
    <Card heading="Vault Members">
      <div class="vault-topbar">
        <div></div>
        <div class="glass-action-row">
          <Button variant="secondary" onclick={() => { showMemberManagement = !showMemberManagement; }}>
            {showMemberManagement ? 'Hide members' : 'Manage members'}
          </Button>
        </div>
      </div>

      {#if showMemberManagement}
        {#if vaultMembers.length === 0}
          <EmptyState title="No members" detail="Adding members is not available yet. It needs the Ruru tray app vault screen, which is being built." />
        {:else}
          <div class="glass-table-wrap">
            <table class="glass-table">
              <caption class="glass-visually-hidden">Vault members with user ID, added by, added at, and actions</caption>
              <thead>
                <tr>
                  <th scope="col">User ID</th>
                  <th scope="col">Added by</th>
                  <th scope="col">Added at</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {#each vaultMembers as member (member.id)}
                  <tr>
                    <td>{member.user_id}</td>
                    <td>{member.added_by}</td>
                    <td>{formatDate(member.added_at)}</td>
                    <td>
                      <div class="glass-action-row">
                        <Button
                          variant="danger"
                          onclick={() => handleRemoveMember(member.user_id)}
                          disabled={removingMemberId === member.user_id}
                        >
                          {removingMemberId === member.user_id ? 'Removing...' : 'Remove'}
                        </Button>
                      </div>
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}

        {#if statusMsg && (statusMsg.includes('rotation') || statusMsg.includes('CVK'))}
          <div class="glass-notice glass-notice--warning" role="status" style="margin-top: var(--glass-space-3);">
            <strong>Action required:</strong> {statusMsg}
            <div class="glass-action-row" style="margin-top: var(--glass-space-2);">
              <Button variant="secondary" onclick={handleRotateCVK} disabled={rotatingCVK}>
                {rotatingCVK ? 'Rotating...' : 'Rotate CVK (requires tray app)'}
              </Button>
            </div>
          </div>
        {/if}
      {/if}
    </Card>
  {/if}

  {#if showCreateVault}
    <Modal open={showCreateVault} title="Create new vault" onclose={() => { showCreateVault = false; createdRecoveryKeyOnce = ''; }}>
      <div class="vault-create-stack">
        {#if createdRecoveryKeyOnce}
          <div class="glass-notice glass-notice--warning" role="alert">
            Save this recovery key now. It is shown only once. Without the master password and the recovery key nobody can open the vault, not even an administrator.
          </div>
          <div class="vault-recovery-box glass-surface-dense vault-mono">{createdRecoveryKeyOnce}</div>
          <div class="glass-action-row" style="justify-content: flex-end; gap: var(--glass-space-2);">
            <Button variant="secondary" onclick={() => void copyField('Recovery key', createdRecoveryKeyOnce)}>Copy recovery key</Button>
            <Button onclick={() => { createdRecoveryKeyOnce = ''; showCreateVault = false; }}>Done</Button>
          </div>
        {:else}
          <form class="vault-create-stack" onsubmit={handleCreatePersonalVault}>
            <p class="vault-meta">Create your encrypted Personal vault here. Your master password stays in this browser and is never sent to the server.</p>
            <Input
              id="vault-create-master-pw"
              label="Master password (at least 12 characters)"
              type="password"
              bind:value={createMasterPw}
              required
            />
            <Input
              id="vault-create-confirm-pw"
              label="Confirm master password"
              type="password"
              bind:value={createConfirmPw}
              required
            />
            <div class="glass-action-row" style="justify-content: flex-end; gap: var(--glass-space-2);">
              <Button variant="secondary" onclick={() => { showCreateVault = false; }}>Cancel</Button>
              <Button type="submit" disabled={creatingVault}>{creatingVault ? 'Creating...' : 'Create Personal vault'}</Button>
            </div>
          </form>

          <details class="vault-tray-details">
            <summary>Or create a vault in the Ruru desktop tray app</summary>
            <ol>
              <li>Open the Ruru tray app on your computer.</li>
              <li>Click Password vault in the left menu.</li>
              <li>Choose Personal vault for your own passwords, or Shared vault to share passwords with the team of a Client.</li>
              <li>Type and confirm a master password, then copy and save the recovery key shown once. Without the master password and the recovery key nobody can open the vault, not even an administrator.</li>
            </ol>
          </details>
        {/if}
      </div>
    </Modal>
  {/if}

  {#if confirmPermanentDeleteItem}
    <Modal
      open={Boolean(confirmPermanentDeleteItem)}
      title="Delete item permanently"
      onclose={() => { confirmPermanentDeleteItem = null; }}
    >
      <div class="vault-create-stack">
        <div class="glass-notice glass-notice--warning" role="alert">
          Permanently deleting <strong>{confirmPermanentDeleteItem.payload.name}</strong> cannot be undone. This item will be removed from Trash forever.
        </div>
        <div class="glass-action-row" style="justify-content: flex-end; gap: var(--glass-space-2);">
          <Button variant="secondary" onclick={() => { confirmPermanentDeleteItem = null; }} disabled={deletingPermanent}>Cancel</Button>
          <Button variant="danger" onclick={handleConfirmPermanentDelete} disabled={deletingPermanent}>
            {deletingPermanent ? 'Deleting...' : 'Delete permanently'}
          </Button>
        </div>
      </div>
    </Modal>
  {/if}

  <VaultItemModal
    open={showItemModal}
    mode={itemModalMode}
    initialItem={editingItem}
    existingFolders={folders.map((f) => f.name)}
    saving={savingItem}
    onclose={() => { showItemModal = false; editingItem = null; }}
    onsave={handleSaveItem}
    onOpenGenerator={(cb) => openGenerator(cb)}
  />

  <VaultGeneratorModal
    open={showGeneratorModal}
    onclose={() => { showGeneratorModal = false; generatorCallback = undefined; }}
    onuse={generatorCallback}
  />

  {#if selectedVault && isUnlocked}
    <VaultImportExportModal
      open={showImportExportModal}
      vaultHeaderId={selectedVault.id}
      vaultType={selectedVaultType}
      vaultHeader={selectedVault}
      items={decryptedItems}
      offline={offlineMode}
      onclose={() => { showImportExportModal = false; }}
      onImportItems={handleImportItems}
    />
  {/if}
</div>

<style>
  .vault-offline-banner {
    display: flex;
    align-items: center;
    gap: var(--glass-space-2);
  }
  .vault-topbar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--glass-space-3);
    margin-bottom: var(--glass-space-4);
  }
  .vault-lock-controls {
    align-items: center;
    gap: var(--glass-space-2);
  }
  .vault-autolock-label {
    font-size: var(--glass-type-xs);
    color: var(--glass-text-secondary);
  }
  .vault-list {
    display: grid;
    gap: var(--glass-space-2);
  }
  .vault-selector-card {
    width: 100%;
    text-align: left;
    padding: var(--glass-space-3) var(--glass-space-4);
    border-radius: var(--glass-radius-md);
    border: 1px solid var(--glass-border-subtle);
    cursor: pointer;
    color: var(--glass-text-primary);
  }
  .vault-selector-card--active {
    border-color: var(--glass-accent);
  }
  .vault-info {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-1);
  }
  .vault-name-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--glass-space-2);
  }
  .vault-name {
    font-weight: var(--glass-weight-medium);
  }
  .vault-meta {
    display: flex;
    flex-wrap: wrap;
    gap: var(--glass-space-3);
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
  }
  .vault-unlock-form {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-3);
    max-width: 420px;
  }
  .vault-unlocking-state {
    display: flex;
    align-items: center;
    gap: var(--glass-space-2);
  }
  .vault-toolbar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--glass-space-3);
    margin-bottom: var(--glass-space-4);
  }
  .vault-search-wrap {
    flex: 1;
    min-width: 220px;
  }
  .vault-input,
  .vault-select {
    padding: var(--glass-space-2) var(--glass-space-3);
    border-radius: var(--glass-radius-sm);
    background: var(--glass-surface-fill);
    color: var(--glass-text-primary);
    border: 1px solid var(--glass-border-subtle);
    font-size: var(--glass-type-sm);
  }
  .vault-input {
    width: 100%;
  }
  .vault-workspace {
    display: grid;
    grid-template-columns: 200px minmax(240px, 1fr) minmax(280px, 1.2fr);
    gap: var(--glass-space-4);
    align-items: start;
  }
  @media (max-width: 960px) {
    .vault-workspace {
      grid-template-columns: 1fr;
    }
  }
  .vault-rail {
    padding: var(--glass-space-3);
    border-radius: var(--glass-radius-md);
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-1);
  }
  .vault-rail-btn {
    display: flex;
    justify-content: space-between;
    align-items: center;
    width: 100%;
    padding: var(--glass-space-2) var(--glass-space-3);
    border-radius: var(--glass-radius-sm);
    border: 1px solid transparent;
    background: transparent;
    color: var(--glass-text-primary);
    font-size: var(--glass-type-sm);
    cursor: pointer;
    text-align: left;
  }
  .vault-rail-btn--active {
    background: var(--glass-surface-fill);
    border-color: var(--glass-accent);
  }
  .vault-rail-heading {
    margin-top: var(--glass-space-3);
    padding: 0 var(--glass-space-2);
    font-size: var(--glass-type-xs);
    font-weight: var(--glass-weight-semibold);
    text-transform: uppercase;
    color: var(--glass-text-secondary);
  }
  .vault-rail-empty {
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
    padding: var(--glass-space-2);
    margin: 0;
  }
  .vault-items-col {
    min-width: 0;
  }
  .vault-item-list {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-2);
  }
  .vault-item-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--glass-space-2);
    padding: var(--glass-space-2) var(--glass-space-3);
    border-radius: var(--glass-radius-md);
    border: 1px solid var(--glass-border-subtle);
  }
  .vault-item-row--active {
    border-color: var(--glass-accent);
  }
  .vault-item-select {
    flex: 1;
    background: transparent;
    border: none;
    color: var(--glass-text-primary);
    text-align: left;
    cursor: pointer;
    padding: var(--glass-space-1) 0;
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-1);
  }
  .vault-item-title-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--glass-space-2);
  }
  .vault-fav-btn {
    background: transparent;
    border: 1px solid var(--glass-border-subtle);
    border-radius: var(--glass-radius-sm);
    color: var(--glass-text-secondary);
    font-size: var(--glass-type-xs);
    padding: var(--glass-space-1) var(--glass-space-2);
    cursor: pointer;
  }
  .vault-detail-col {
    padding: var(--glass-space-4);
    border-radius: var(--glass-radius-md);
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-3);
  }
  .vault-detail-header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    flex-wrap: wrap;
    gap: var(--glass-space-3);
    padding-bottom: var(--glass-space-3);
    border-bottom: 1px solid var(--glass-border-subtle);
  }
  .vault-detail-title {
    margin: 0 0 var(--glass-space-2) 0;
    font-size: var(--glass-type-lg);
  }
  .vault-field-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--glass-space-2);
    padding: var(--glass-space-2) 0;
    border-bottom: 1px solid var(--glass-border-subtle);
  }
  .vault-field-label {
    font-size: var(--glass-type-xs);
    color: var(--glass-text-secondary);
  }
  .vault-field-value {
    font-size: var(--glass-type-sm);
    color: var(--glass-text-primary);
    word-break: break-word;
  }
  .vault-notes {
    white-space: pre-wrap;
  }
  .vault-mono {
    font-family: var(--glass-font-mono);
  }
  .vault-create-stack {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-3);
  }
  .vault-recovery-box {
    padding: var(--glass-space-3);
    border-radius: var(--glass-radius-md);
    word-break: break-all;
    font-size: var(--glass-type-sm);
  }
  .vault-tray-details {
    font-size: var(--glass-type-sm);
    color: var(--glass-text-secondary);
  }
  .glass-table-wrap {
    overflow-x: auto;
    border-radius: var(--glass-radius-md);
    background: var(--glass-surface-fill-dense);
    border: 1px solid var(--glass-border-subtle);
  }
  .glass-table {
    width: 100%;
    border-collapse: collapse;
    color: var(--glass-text-primary);
    font-size: var(--glass-type-sm);
  }
  .glass-table th,
  .glass-table td {
    padding: var(--glass-space-3) var(--glass-space-4);
    text-align: left;
    border-bottom: 1px solid var(--glass-border-subtle);
  }
  .glass-table th {
    font-size: var(--glass-type-xs);
    font-weight: var(--glass-weight-semibold);
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--glass-text-secondary);
    background: var(--glass-surface-fill);
  }
  .glass-table tbody tr:last-child td {
    border-bottom: none;
  }
  .glass-visually-hidden {
    position: absolute;
    width: 1px;
    height: 1px;
    padding: 0;
    margin: -1px;
    overflow: hidden;
    clip: rect(0, 0, 0, 0);
    white-space: nowrap;
    border: 0;
  }
</style>
