<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { ruruApi, type ApiClientSite } from '../../lib/api';
  import { Button, Card, EmptyState, Input, Modal, Skeleton } from '../../lib/ui';
  import type { AuthMeResponse } from '../../lib/api';

  interface Props {
    clientId: string;
    currentAdmin: AuthMeResponse['admin'] | null;
    onSaved: () => Promise<void>;
  }

  let { clientId, currentAdmin, onSaved }: Props = $props();

  const canManage = $derived(
    currentAdmin?.role === 'owner' || currentAdmin?.role === 'msp_admin' || currentAdmin?.role === 'client_admin'
  );

  let sites = $state<ApiClientSite[]>([]);
  let loading = $state(true);
  let err = $state('');

  let adding = $state(false);
  let newSiteName = $state('');
  let addErr = $state('');

  let editingId = $state<string | null>(null);
  let editSiteName = $state('');

  let deletingId = $state<string | null>(null);
  let deleteLoading = $state(false);
  let deleteErr = $state('');

  async function loadSites(): Promise<void> {
    loading = true;
    err = '';
    try {
      const res = await ruruApi.listClientSites(clientId);
      sites = res.sites ?? [];
    } catch (e) {
      err = e instanceof Error ? e.message : 'Failed to load sites.';
    } finally {
      loading = false;
    }
  }

  async function handleAdd(e: SubmitEvent): Promise<void> {
    e.preventDefault();
    if (!canManage) return;
    const name = newSiteName.trim();
    if (!name) {
      addErr = 'Site name is required.';
      return;
    }
    if (name.length > 128) {
      addErr = 'Site name must be at most 128 characters.';
      return;
    }
    adding = true;
    addErr = '';
    try {
      await ruruApi.createClientSite(clientId, name);
      newSiteName = '';
      adding = false;
      notice = 'Site added.';
      await onSaved();
      await loadSites();
    } catch (e) {
      addErr = e instanceof Error ? e.message : 'Could not add site.';
      adding = false;
    }
  }

  function startEdit(site: ApiClientSite): void {
    editingId = site.id;
    editSiteName = site.name;
  }

  async function handleEdit(site: ApiClientSite, e: SubmitEvent): Promise<void> {
    e.preventDefault();
    const name = editSiteName.trim();
    if (!name) return;
    if (name.length > 128) {
      deleteErr = 'Site name must be at most 128 characters.';
      return;
    }
    try {
      await ruruApi.renameClientSite(clientId, site.id, name);
      editingId = null;
      notice = 'Site renamed.';
      await onSaved();
      await loadSites();
    } catch (e) {
      deleteErr = e instanceof Error ? e.message : 'Could not rename site.';
    }
  }

  function confirmDelete(site: ApiClientSite): void {
    deletingId = site.id;
    deleteErr = '';
  }

  async function handleDelete(site: ApiClientSite): Promise<void> {
    if (!deletingId) return;
    deleteLoading = true;
    deleteErr = '';
    try {
      await ruruApi.deleteClientSite(clientId, site.id);
      deletingId = null;
      notice = 'Site deleted.';
      await onSaved();
      await loadSites();
    } catch (e) {
      const msg = e instanceof Error ? e.message : 'Could not delete site.';
      deleteErr = msg;
      if (msg.includes('devices are assigned')) {
        deleteErr = 'Cannot delete this site while devices are assigned to it. Move or remove those devices first.';
      }
    } finally {
      deleteLoading = false;
    }
  }

  let notice = $state('');

  // Initial load
  $effect(() => {
    loadSites();
  });
</script>

<Card heading="Sites">
  <p class="card-desc">Physical or logical locations for this company. Devices are assigned to one site each. Used for filters and reporting.</p>

  {#if notice}
    <div class="glass-notice glass-notice--success" role="status">{notice}</div>
  {/if}
  {#if err}
    <EmptyState title="Could not load sites" detail={err}>
      {#snippet action()}<Button onclick={loadSites} variant="secondary">Try again</Button>{/snippet}
    </EmptyState>
  {:else if loading}
    <Skeleton lines={3} label="Loading sites" />
  {:else if sites.length === 0}
    <EmptyState title="No sites yet" detail="Add a site to start organizing devices by location.">
      {#snippet action()}
        <Button onclick={() => adding = true}>Add first site</Button>
      {/snippet}
    </EmptyState>
  {:else}
    <div class="glass-table-wrap">
      <table class="glass-table">
        <thead>
          <tr>
            <th scope="col">Site</th>
            <th scope="col">Devices</th>
            <th scope="col">Created</th>
            <th scope="col">Actions</th>
          </tr>
        </thead>
        <tbody>
          {#each sites as site (site.id)}
            {#if editingId === site.id}
              <tr class="editing-row">
                <td>
                  <form onsubmit={(e) => handleEdit(site, e)} class="glass-edit-form">
                    <input type="text" class="glass-input" bind:value={editSiteName} maxlength={128} />
                    <Button type="submit" variant="primary" size="sm">Save</Button>
                    <Button type="button" variant="ghost" size="sm" onclick={() => { editingId = null; }}>Cancel</Button>
                  </form>
                </td>
                <td>{site.device_count}</td>
                <td>{new Date(site.created_at).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' })}</td>
                <td></td>
              </tr>
            {:else}
              <tr>
                <td><strong>{site.name}</strong></td>
                <td>{site.device_count}</td>
                <td>{new Date(site.created_at).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' })}</td>
                <td>
                  <div class="glass-action-buttons">
                    {#if canManage}
                      <Button variant="ghost" size="sm" onclick={() => startEdit(site)}>Rename</Button>
                      {#if site.device_count === 0}
                        <Button variant="danger" size="sm" onclick={() => confirmDelete(site)}>Delete</Button>
                      {:else}
                        <Button variant="danger" size="sm" disabled>Delete</Button>
                      {/if}
                    {/if}
                  </div>
                </td>
              </tr>
            {/if}
          {/each}
        </tbody>
      </table>
    </div>
  {/if}

  {#if canManage}
    <form onsubmit={handleAdd} class="glass-add-form">
      <h4 class="glass-add-heading">Add a site</h4>
      <div class="glass-form-row">
        <Input
          id="new-site-name"
          label="Site name"
          tip="Name of the physical or logical location, for example Auckland HQ or Warehouse."
          required
          bind:value={newSiteName}
          disabled={adding}
          maxlength={128}
        />
        <Button type="submit" loading={adding}>{adding ? 'Adding...' : 'Add site'}</Button>
      </div>
      {#if addErr}
        <div class="glass-notice glass-notice--warning" role="alert">{addErr}</div>
      {/if}
    </form>
  {/if}

  <Modal open={!!deletingId} title="Delete site" onclose={() => { deletingId = null; deleteErr = ''; }}>
    <p>Delete this site? This cannot be undone.</p>
    {#if deleteErr}
      <div class="glass-notice glass-notice--warning" role="alert">{deleteErr}</div>
    {/if}
    <div class="glass-action-row">
      <Button variant="secondary" onclick={() => { deletingId = null; deleteErr = ''; }}>Cancel</Button>
      <Button variant="danger" loading={deleteLoading} onclick={() => { const site = sites.find(s => s.id === deletingId); if (site) handleDelete(site); }}>
        {deleteLoading ? 'Deleting...' : 'Delete site'}
      </Button>
    </div>
  </Modal>
</Card>

<style>
  .card-desc {
    color: var(--glass-text-secondary);
    margin-bottom: var(--glass-space-4);
    font-size: var(--glass-type-sm);
  }
  .glass-table-wrap {
    overflow-x: auto;
    margin-bottom: var(--glass-space-5);
  }
  .editing-row {
    background: var(--glass-surface-fill-dense);
  }
  .glass-edit-form {
    display: flex;
    gap: var(--glass-space-2);
    align-items: center;
  }
  .glass-action-buttons {
    display: flex;
    gap: var(--glass-space-2);
    flex-wrap: wrap;
  }
  .glass-add-form {
    border-top: 1px solid rgba(255, 255, 255, 0.1);
    padding-top: var(--glass-space-5);
  }
  .glass-add-form .glass-form-row {
    display: flex;
    gap: var(--glass-space-3);
    align-items: flex-end;
  }
  .glass-add-heading {
    margin: 0 0 var(--glass-space-3);
    font-size: var(--glass-type-md);
  }
  .glass-action-row {
    display: flex;
    gap: var(--glass-space-3);
    justify-content: flex-end;
    margin-top: var(--glass-space-4);
  }
</style>
