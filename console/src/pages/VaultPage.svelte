<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import {
    ruruApi,
    type ApiVaultHeader,
    type ApiVaultItem,
    type ApiClient,
    type AuthMeResponse,
    type ApiClientVaultMember,
  } from '../lib/api';
  import { Button, Modal, Card, Badge, Skeleton, EmptyState, Tabs } from '../lib/ui';
  import VaultHealthPanel from '../components/VaultHealthPanel.svelte';
  import { performPasskeyStepUp } from '../lib/api';

  interface Props {
    readonly currentAdmin: AuthMeResponse['admin'];
    readonly clients: ApiClient[];
    readonly selectedClientId: string;
    readonly onClientChange: (clientId: string) => Promise<void>;
  }

  let { currentAdmin: _currentAdmin, clients, selectedClientId: _selectedClientId, onClientChange: _onClientChange }: Props = $props();

  let loading = $state(true);
  let vaultHeaders = $state<ApiVaultHeader[]>([]);
  let vaultItems = $state<ApiVaultItem[]>([]);
  let selectedVaultHeaderId = $state<string>('');
  let errorMsg = $state('');
  let statusMsg = $state('');
  let activeTab = $state<'personal' | 'shared'>('personal');
  let showCreateVault = $state(false);

  // Client vault member management
  let vaultMembers = $state<ApiClientVaultMember[]>([]);
  let showMemberManagement = $state(false);
  let removingMemberId = $state<string | null>(null);
  let rotatingCVK = $state(false);
  let showHealthPanel = $state(false);

  const healthItems = $derived(
    vaultItems.map((item) => ({
      id: item.id,
      password: '',
      updatedAt: item.updated_at,
    }))
  );

  async function loadVaultHeaders(): Promise<void> {
    loading = true;
    errorMsg = '';
    try {
      const res = await ruruApi.listVaultHeaders();
      const personal: ApiVaultHeader[] = res.personal ?? [];
      const client: ApiVaultHeader[] = res.client ?? [];
      vaultHeaders = [...personal, ...client];
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Unable to load vaults.';
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    void loadVaultHeaders();
  });

  async function loadVaultItems(vaultHeaderId: string): Promise<void> {
    try {
      const res = await ruruApi.listVaultItems(vaultHeaderId);
      vaultItems = res.items ?? [];
      if (isSharedVault()) {
        await loadVaultMembers();
      }
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Unable to load vault items.';
    }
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
    return new Date(dateStr).toLocaleString();
  }

  function filteredVaults(): ApiVaultHeader[] {
    if (activeTab === 'personal') {
      return vaultHeaders.filter((v) => !v.client_id);
    }
    return vaultHeaders.filter((v) => v.client_id);
  }

  function currentClientName(): string {
    if (!selectedVaultHeaderId) return '';
    const vault = vaultHeaders.find((v) => v.id === selectedVaultHeaderId);
    if (!vault?.client_id) return '';
    const client = clients.find((c) => c.id === vault.client_id);
    return client?.name ?? vault.client_id;
  }

  function selectedVault(): ApiVaultHeader | undefined {
    return vaultHeaders.find((v) => v.id === selectedVaultHeaderId);
  }

  function isSharedVault(): boolean {
    return selectedVault()?.client_id !== undefined;
  }

  async function loadVaultMembers(): Promise<void> {
    if (!selectedVaultHeaderId || !isSharedVault()) return;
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
  {#if errorMsg}
    <div class="glass-notice glass-notice--warning" role="alert">{errorMsg}</div>
  {/if}
  {#if statusMsg}
    <div class="glass-notice glass-notice--success" role="status">{statusMsg}</div>
  {/if}

  <Card heading="Password Vault" subheading="Manage your personal and shared vaults. Items are end-to-end encrypted on your device.">
    <div class="glass-action-row" style="justify-content: space-between; align-items: flex-start; flex-wrap: wrap; gap: var(--glass-space-3); margin-bottom: var(--glass-space-4);">
      <div></div>
      <div class="glass-action-row">
        <Button variant="secondary" onclick={() => { showCreateVault = true; }}>
          New vault
        </Button>
      </div>
    </div>

    {#if loading && vaultHeaders.length === 0}
      <div style="aria-busy: true;">
        <Card heading="Vaults">
          <Skeleton lines={3} label="Loading vaults" />
        </Card>
      </div>
    {:else if vaultHeaders.length === 0}
      <EmptyState title="No vaults yet" detail="Personal vault is your own store for passwords and notes on your device. Only you can open it. Shared vault for a Client lets your team share passwords and notes. A Client admin adds members who can open it.">
        {#snippet action()}
          <Button onclick={() => { showCreateVault = true; }}>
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

      <div style="display: grid; gap: var(--glass-space-2);">
        {#each filteredVaults() as vault (vault.id)}
          <div
            class="glass-surface-dense glass-surface-sm {selectedVaultHeaderId === vault.id ? 'glass-surface-fill-hover' : ''}"
            role="button"
            tabindex="0"
            onclick={() => {
              selectedVaultHeaderId = vault.id;
              loadVaultItems(vault.id);
            }}
            onkeydown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); selectedVaultHeaderId = vault.id; loadVaultItems(vault.id); } }}
            style="padding: var(--glass-space-3) var(--glass-space-4); border-radius: var(--glass-radius-md); border: 1px solid transparent; background-image: var(--glass-border); background-origin: border-box; cursor: pointer; transition: background var(--glass-transition-fast) var(--glass-easing), border-color var(--glass-transition-fast) var(--glass-easing);"
          >
            <div style="display: flex; justify-content: space-between; align-items: center;">
              <div class="vault-info">
                <div class="vault-name-row">
                  <span class="vault-name">{vault.client_id ? 'Shared: ' + currentClientName() : 'Personal vault'}</span>
                  <Badge>{getVaultTypeLabel(vault)}</Badge>
                </div>
                <div class="vault-meta">
                  <span>Items: {vault.item_count ?? 0}</span>
                  <span>Last sync: {formatDate(vault.updated_at)}</span>
                </div>
              </div>
            </div>
          </div>
        {/each}
      </div>
    {/if}
  </Card>

  {#if selectedVaultHeaderId}
    <Card heading="Vault Items">
      <div class="glass-action-row" style="justify-content: space-between; align-items: flex-start; flex-wrap: wrap; gap: var(--glass-space-3); margin-bottom: var(--glass-space-4);">
        <div></div>
        <div class="glass-action-row">
          <Button variant="secondary" disabled>Add item (tray app only)</Button>
          <Button variant="secondary" onclick={() => { showHealthPanel = !showHealthPanel; }}>
            {showHealthPanel ? 'Hide password health' : 'Password health'}
          </Button>
        </div>
      </div>

      {#if vaultItems.length === 0}
        <EmptyState title="No items in this vault" detail="Adding items needs the Ruru tray app vault screen, which is being built. Until then this vault stays empty. Item contents are encrypted client-side and cannot be viewed from this console." />
      {:else}
        <div class="glass-table-wrap">
          <table class="glass-table">
            <caption class="glass-visually-hidden">Vault items with type and updated time. Titles are encrypted client-side and not visible in this console.</caption>
            <thead>
              <tr>
                <th scope="col">Type</th>
                <th scope="col">Updated</th>
              </tr>
            </thead>
            <tbody>
              {#each vaultItems as item (item.id)}
                <tr>
                  <td><Badge>{getItemTypeLabel(item.type)}</Badge></td>
                  <td>{formatDate(item.updated_at)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
      {#if showHealthPanel}
        <VaultHealthPanel items={healthItems} />
      {/if}
    </Card>
  {/if}

  {#if selectedVaultHeaderId && isSharedVault()}
    <Card heading="Vault Members">
      <div class="glass-action-row" style="justify-content: space-between; align-items: flex-start; flex-wrap: wrap; gap: var(--glass-space-3); margin-bottom: var(--glass-space-4);">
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
    <Modal open={showCreateVault} title="Create new vault" onclose={() => { showCreateVault = false; }}>
      <div style="display: flex; flex-direction: column; gap: var(--glass-space-4);">
        <p>Your vault is locked with a master password that only you know. The password and the keys never leave your computer, so a vault is created in the Ruru tray app and not in this browser.</p>
        <ol>
          <li>Open the Ruru tray app on your computer.</li>
          <li>Click Password vault in the left menu.</li>
          <li>Choose Personal vault for your own passwords, or Shared vault to share passwords with the team of a Client.</li>
          <li>Type and confirm a master password, then copy and save the recovery key shown once. Without the master password and the recovery key nobody can open the vault, not even an administrator.</li>
        </ol>
        <p>A vault made in the tray app is stored encrypted on that computer only. Showing it on this page, adding passwords and sharing it with a team are not built yet.</p>
        <div class="glass-action-row">
          <Button onclick={() => { showCreateVault = false; }}>Close</Button>
        </div>
      </div>
    </Modal>
  {/if}
</div>

<style>
  .vault-info {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-1);
  }
  .vault-name-row {
    display: flex;
    align-items: center;
    gap: var(--glass-space-2);
  }
  .vault-name {
    font-weight: var(--glass-weight-medium);
  }
  .vault-meta {
    display: flex;
    gap: var(--glass-space-4);
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
  }
  .glass-table-wrap {
    overflow-x: auto;
    border-radius: var(--glass-radius-md);
    background: var(--glass-surface-fill-dense);
    backdrop-filter: blur(var(--glass-blur-strong)) saturate(var(--glass-saturate));
    -webkit-backdrop-filter: blur(var(--glass-blur-strong)) saturate(var(--glass-saturate));
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    box-shadow:
      var(--glass-highlight-strong),
      var(--glass-shadow-md);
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
    border-bottom: 1px solid rgba(255, 255, 255, 0.08);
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
