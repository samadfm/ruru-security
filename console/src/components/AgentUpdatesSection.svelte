<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import {
    ruruApi,
    type ApiAgentRelease,
    type ApiAuditEntry,
    type ApiClient,
    type ApiDevice,
    type AuthMeResponse,
  } from '../lib/api';

  interface Props {
    currentAdmin: AuthMeResponse['admin'] | null;
    clients: ApiClient[];
  }

  let { currentAdmin, clients }: Props = $props();

  const isOwner = $derived(currentAdmin?.role === 'owner');
  let selectedClientId = $state('');
  const effectiveClientId = $derived(selectedClientId || clients[0]?.id || '');

  let releases = $state<ApiAgentRelease[]>([]);
  let rolloutMode = $state<'automatic' | 'pinned' | 'paused'>('automatic');
  let pinnedReleaseId = $state('');
  let devices = $state<ApiDevice[]>([]);
  let rollbacks = $state<ApiAuditEntry[]>([]);

  let selectedFile = $state<File | null>(null);
  let uploading = $state(false);
  let savingRollout = $state(false);
  let refreshingDevice = $state<Record<string, boolean>>({});
  let notice = $state('');
  let errMsg = $state('');

  async function loadReleases(): Promise<void> {
    try {
      const res = await ruruApi.listReleases();
      releases = res.releases ?? [];
    } catch {
      releases = [];
    }
  }

  async function loadClientState(cid: string): Promise<void> {
    if (!cid) {
      devices = [];
      rollbacks = [];
      return;
    }
    try {
      const [pol, devRes, auditRes] = await Promise.all([
        ruruApi.getClientRollout(cid),
        ruruApi.listDevices(cid),
        ruruApi.getClientAudit(cid),
      ]);
      rolloutMode = pol.mode ?? 'automatic';
      pinnedReleaseId = pol.pinned_release_id ?? '';
      devices = devRes.devices ?? [];
      rollbacks = (auditRes.items ?? []).filter((e) => e.action === 'release.rollback');
    } catch {
      devices = [];
      rollbacks = [];
    }
  }

  onMount(() => {
    void loadReleases();
  });

  $effect(() => {
    void loadClientState(effectiveClientId);
  });

  async function fileToBase64AndSha256(file: File): Promise<{ b64: string; sha256: string }> {
    const buf = await file.arrayBuffer();
    const digest = await crypto.subtle.digest('SHA-256', buf);
    const sha256 = Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    const bytes = new Uint8Array(buf);
    let binary = '';
    for (const byte of bytes) {
      binary += String.fromCharCode(byte);
    }
    return { b64: btoa(binary), sha256 };
  }

  async function handleUpload(e: Event): Promise<void> {
    e.preventDefault();
    if (!selectedFile) return;
    uploading = true;
    errMsg = '';
    notice = '';
    try {
      const { b64, sha256 } = await fileToBase64AndSha256(selectedFile);
      const saved = await ruruApi.uploadReleaseBundle(b64, sha256);
      notice = `Uploaded version ${saved.version}. New updates roll out to a small test group first, then to all computers after 24 hours.`;
      selectedFile = null;
      await loadReleases();
    } catch (err) {
      errMsg = err instanceof Error ? err.message : 'Could not upload release package.';
    } finally {
      uploading = false;
    }
  }

  async function handleSaveRollout(e: Event): Promise<void> {
    e.preventDefault();
    if (!effectiveClientId) return;
    savingRollout = true;
    errMsg = '';
    notice = '';
    try {
      await ruruApi.saveClientRollout(
        effectiveClientId,
        rolloutMode,
        rolloutMode === 'pinned' ? pinnedReleaseId : undefined
      );
      notice = 'Saved update setting for your Company.';
    } catch (err) {
      errMsg = err instanceof Error ? err.message : 'Could not save update setting.';
    } finally {
      savingRollout = false;
    }
  }

  async function handleRefreshDevice(deviceId: string): Promise<void> {
    refreshingDevice = { ...refreshingDevice, [deviceId]: true };
    errMsg = '';
    try {
      await ruruApi.listDevices(effectiveClientId);
      // Reload client state to get fresh device data
      await loadClientState(effectiveClientId);
    } catch (err) {
      errMsg = err instanceof Error ? err.message : 'Could not refresh device.';
    } finally {
      refreshingDevice = { ...refreshingDevice, [deviceId]: false };
    }
  }

  function formatDate(iso: string): string {
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? iso : d.toLocaleDateString();
  }

  function getAgentVersion(dev: ApiDevice): string {
    const version = dev.agent_version?.trim();
    if (!version || version === '0.1.0-dev') {
      return 'Unknown';
    }
    return version;
  }

  type AgentUpdateStatus = 'up-to-date' | 'update-pending' | 'unknown';

  function getAgentUpdateStatus(dev: ApiDevice): AgentUpdateStatus {
    const version = dev.agent_version?.trim();
    if (!version || version === '0.1.0-dev') {
      return 'unknown';
    }
    // In a real implementation, the agent would report its update state.
    // For now, derive from version: if it matches the latest release, it's up to date.
    const latestRelease = releases[0];
    if (latestRelease && version === latestRelease.version) {
      return 'up-to-date';
    }
    if (latestRelease && version !== latestRelease.version) {
      return 'update-pending';
    }
    return 'unknown';
  }

  function getStatusLabel(status: AgentUpdateStatus): string {
    switch (status) {
      case 'up-to-date':
        return 'Up to date';
      case 'update-pending':
        return 'Update pending';
      case 'unknown':
      default:
        return 'Unknown';
    }
  }

  function getStatusClass(status: AgentUpdateStatus): string {
    switch (status) {
      case 'up-to-date':
        return 'badge badge-ok';
      case 'update-pending':
        return 'badge badge-warn';
      case 'unknown':
      default:
        return 'badge badge-muted';
    }
  }
</script>

<section class="card mt-16" aria-labelledby="agent-updates-heading">
  <h2 id="agent-updates-heading">Agent updates</h2>
  <p>
    Computers verify every signed update package themselves before installing. If a new version has
    a problem, the computer switches back to its previous working version automatically.
  </p>

  {#if notice}
    <div class="notice notice-ok mb-12" role="status">{notice}</div>
  {/if}
  {#if errMsg}
    <div class="notice notice-warn mb-12" role="alert">{errMsg}</div>
  {/if}

  {#if isOwner}
    <form class="mt-16" onsubmit={handleUpload}>
      <h3>Upload a signed update</h3>
      <p class="meta-line">
        Choose a signed Ruru update zip file. You will be asked to confirm with your passkey.
      </p>
      <div class="action-row">
        <input
          type="file"
          accept=".zip"
          onchange={(e) => {
            const input = e.currentTarget as HTMLInputElement;
            selectedFile = input.files?.[0] ?? null;
          }}
        />
        <button type="submit" class="btn" disabled={uploading || !selectedFile}>
          {uploading ? 'Uploading...' : 'Upload update'}
        </button>
      </div>
    </form>
  {/if}

  <div class="mt-16">
    <h3>Available versions</h3>
    {#if releases.length === 0}
      <p class="meta-line">No update packages uploaded yet.</p>
    {:else}
      <table class="data-table">
        <thead>
          <tr>
            <th>Version</th>
            <th>Uploaded</th>
            <th>Valid until</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          {#each releases as rel (rel.id)}
            <tr>
              <td><strong>{rel.version}</strong></td>
              <td>{formatDate(rel.uploaded_at)}</td>
              <td>{formatDate(rel.expires_at)}</td>
              <td>
                {#if rel.paused}
                  <span class="badge badge-danger">Paused</span>
                {:else if rel.expiry_warning}
                  <span class="badge badge-warn">Expiring soon</span>
                {:else}
                  <span class="badge badge-ok">Active</span>
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
      <details class="mt-12">
        <summary>Technical details</summary>
        <ul>
          {#each releases as rel (rel.id)}
            <li>
              <code>{rel.version}</code> (key <code>{rel.key_id}</code>, SHA-256 <code>{rel.bundle_sha256.slice(0, 16)}...</code>)
            </li>
          {/each}
        </ul>
      </details>
    {/if}
  </div>

  {#if clients.length > 0}
    <form class="mt-16" onsubmit={handleSaveRollout}>
      <h3>Rollout per Company</h3>
      <p class="meta-line">Automatic updates are enabled by default. Choose Pinned to stay on a specific version, or Paused to stop updates.</p>
      <div class="form-grid">
        <div class="form-field">
          <label for="rollout-client">Client</label>
          <select
            id="rollout-client"
            class="form-input"
            value={effectiveClientId}
            onchange={(e) => {
              selectedClientId = (e.currentTarget as HTMLSelectElement).value;
            }}
          >
            {#each clients as c (c.id)}
              <option value={c.id}>{c.name}</option>
            {/each}
          </select>
        </div>
        <div class="form-field">
          <label for="rollout-mode">Update policy</label>
          <select id="rollout-mode" class="form-input" bind:value={rolloutMode}>
            <option value="automatic">Automatic</option>
            <option value="pinned">Pinned</option>
            <option value="paused">Paused</option>
          </select>
        </div>
        {#if rolloutMode === 'pinned'}
          <div class="form-field">
            <label for="rollout-pin">Pinned version</label>
            <select id="rollout-pin" class="form-input" bind:value={pinnedReleaseId} required>
              <option value="">Select version...</option>
              {#each releases as rel (rel.id)}
                <option value={rel.id}>{rel.version}</option>
              {/each}
            </select>
          </div>
        {/if}
      </div>
      <div class="action-row mt-12">
        <button type="submit" class="btn btn-secondary" disabled={savingRollout}>
          {savingRollout ? 'Saving...' : 'Save update policy'}
        </button>
      </div>
    </form>

    <div class="mt-16">
      <h3>Agent version per device</h3>
      {#if devices.length === 0}
        <p class="meta-line">No devices enrolled for your Company yet.</p>
      {:else}
        <table class="data-table">
          <thead>
            <tr>
              <th>Computer</th>
              <th>Operating system</th>
              <th>Agent version</th>
              <th>Agent update status</th>
              <th>Device status</th>
            </tr>
          </thead>
          <tbody>
            {#each devices as dev (dev.id)}
              <tr>
                <td>{dev.hostname}</td>
                <td>{dev.os_name} {dev.os_version}</td>
                <td>{getAgentVersion(dev)}</td>
                <td>
                  <span class={getStatusClass(getAgentUpdateStatus(dev))}>{getStatusLabel(getAgentUpdateStatus(dev))}</span>
                  {#if getAgentUpdateStatus(dev) === 'unknown'}
                    <button
                      type="button"
                      class="btn btn-secondary refresh-btn"
                      disabled={refreshingDevice[dev.id]}
                      onclick={() => handleRefreshDevice(dev.id)}
                      aria-label="Refresh agent update status for {dev.hostname}"
                    >
                      {refreshingDevice[dev.id] ? '…' : 'Refresh'}
                    </button>
                  {/if}
                </td>
                <td>{dev.status}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}
    </div>

    <div class="mt-16">
      <h3>Recent rollbacks</h3>
      {#if rollbacks.length === 0}
        <p class="meta-line">No rollbacks recorded for your Company.</p>
      {:else}
        <ul>
          {#each rollbacks as rb (rb.id)}
            <li>
              <strong>{rb.details?.version || 'Update'}</strong> rolled back on {formatDate(rb.at)}:
              {rb.details?.reason || 'Health check did not complete in time.'}
            </li>
          {/each}
        </ul>
      {/if}
    </div>
  {/if}
</section>

<style>
  .refresh-btn {
    margin-left: 8px;
    padding: 4px 10px;
    font-size: 0.8rem;
  }

  .refresh-btn:focus-visible {
    outline: 3px solid var(--glass-status-info);
    outline-offset: 2px;
  }
  .mt-12 {
    margin-top: var(--glass-space-3);
  }
</style>