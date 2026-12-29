<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { Button, Badge, Card, Skeleton, Tabs, Toggle } from '../lib/ui';
  import { ruruApi, type ApiTenantPrivacySettings, type ApiConsentRecord, type ApiDataExportRequest, type ApiAccountDeletionRequest } from '../lib/api';
  interface Props {
    tenantId: string;
    tenantName: string;
    onBack: () => void;
  }
  let { tenantId, tenantName, onBack }: Props = $props();
  type Tab = 'collection' | 'sharing' | 'retention' | 'export' | 'deletion' | 'consent';
  let activeTab = $state<Tab>('collection');
  let loading = $state(true);
  let settings = $state<ApiTenantPrivacySettings>({
    data_collection: {},
    data_sharing: {},
    retention_override: {},
    last_reviewed_at: undefined,
  });
  let originalSettings = $state<ApiTenantPrivacySettings>({
    data_collection: {},
    data_sharing: {},
    retention_override: {},
    last_reviewed_at: undefined,
  });
  let consentRecords = $state<ApiConsentRecord[]>([]);
  let exportRequests = $state<ApiDataExportRequest[]>([]);
  let deletionRequests = $state<ApiAccountDeletionRequest[]>([]);
  let error = $state('');
  let saveStatus = $state<'idle' | 'saving' | 'saved' | 'error'>('idle');
  let exportStatus = $state<'idle' | 'requesting' | 'requested' | 'error'>('idle');
  let deletionStatus = $state<'idle' | 'requesting' | 'requested' | 'cancelling' | 'cancelled' | 'error'>('idle');
  let dataCollectionUnchanged = $derived(
    JSON.stringify(settings.data_collection) === JSON.stringify(originalSettings.data_collection)
  );
  let dataSharingUnchanged = $derived(
    JSON.stringify(settings.data_sharing) === JSON.stringify(originalSettings.data_sharing)
  );
  let collectionForm = $state<Record<string, boolean>>({});
  let sharingForm = $state<Record<string, boolean>>({});
  $effect(() => {
    const form: Record<string, boolean> = {};
    for (const cat of dataCollectionCategories) {
      form[cat.key] = (settings.data_collection[cat.key] ?? false) as boolean;
    }
    collectionForm = form;
  });
  $effect(() => {
    const form: Record<string, boolean> = {};
    for (const cat of dataSharingCategories) {
      form[cat.key] = (settings.data_sharing[cat.key] ?? false) as boolean;
    }
    sharingForm = form;
  });
  const dataCollectionCategories = [
    { key: 'account', label: 'Account information', description: 'Name, email, country, subscription details', required: true },
    { key: 'devices', label: 'Device inventory', description: 'Hostname, OS, hardware, installed apps, agent version', required: true },
    { key: 'posture', label: 'Security posture', description: 'Configuration checks, compliance scores, health metrics', required: true },
    { key: 'threats', label: 'Threat detections', description: 'Malware, phishing, exploit attempts found on devices', required: true },
    { key: 'web_blocks', label: 'Web filtering blocks', description: 'Blocked domains (per-user profiles only, retained 30 days)', required: false },
    { key: 'vault', label: 'Password vault metadata', description: 'Vault structure (contents are end-to-end encrypted)', required: false },
  ];
  const dataSharingCategories = [
    { key: 'msp', label: 'Managed Service Provider', description: 'Your MSP can view device health and alerts', required: false },
    { key: 'email', label: 'Email delivery', description: 'SMTP provider for alert and report emails', required: false },
    { key: 'oidc', label: 'Identity provider', description: 'Optional sign in provider', required: false },
    { key: 'updates', label: 'Software updates', description: 'Software update catalogue', required: false },
    { key: 'osv', label: 'Vulnerability database', description: 'OSV.dev for CVE matching (no device data sent)', required: false },
  ];
  async function loadData(): Promise<void> {
    loading = true;
    error = '';
    try {
      const [s, c, e, d] = await Promise.all([
        ruruApi.getPrivacySettings(tenantId),
        ruruApi.listConsentRecords(tenantId),
        ruruApi.listDataExportRequests(tenantId),
        ruruApi.listAccountDeletionRequests(tenantId),
      ]);
      settings = s;
      originalSettings = { ...s };
      consentRecords = c.records ?? [];
      exportRequests = e.requests ?? [];
      deletionRequests = d.requests ?? [];
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to load privacy settings.';
    } finally {
      loading = false;
    }
  }
  async function saveSettings(): Promise<void> {
    saveStatus = 'saving';
    error = '';
    try {
      await ruruApi.updatePrivacySettings(tenantId, settings);
      originalSettings = { ...settings };
      saveStatus = 'saved';
      setTimeout(() => { saveStatus = 'idle'; }, 3000);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to save settings.';
      saveStatus = 'error';
    }
  }
  async function createExportRequest(): Promise<void> {
    exportStatus = 'requesting';
    error = '';
    try {
      await ruruApi.createDataExportRequest(tenantId);
      exportStatus = 'requested';
      await loadData();
      setTimeout(() => { exportStatus = 'idle'; }, 3000);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to create export request.';
      exportStatus = 'error';
    }
  }
  async function createDeletionRequest(): Promise<void> {
    if (!confirm('This will schedule your account for deletion in 30 days. You can cancel during that period. Continue?')) {
      return;
    }
    deletionStatus = 'requesting';
    error = '';
    try {
      const res = await ruruApi.createAccountDeletionRequest(tenantId);
      deletionStatus = 'requested';
      alert(`Account deletion requested. Confirmation token: ${res.confirmation_token}\n\nSave this token. You will need it to confirm deletion via email.`);
      await loadData();
      setTimeout(() => { deletionStatus = 'idle'; }, 3000);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to create deletion request.';
      deletionStatus = 'error';
    }
  }
  async function cancelDeletionRequest(requestId: string): Promise<void> {
    deletionStatus = 'cancelling';
    error = '';
    try {
      await ruruApi.cancelAccountDeletion(tenantId, requestId);
      deletionStatus = 'cancelled';
      await loadData();
      setTimeout(() => { deletionStatus = 'idle'; }, 3000);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to cancel deletion request.';
      deletionStatus = 'error';
    }
  }
  function formatDate(iso: string): string {
    return new Date(iso).toLocaleString();
  }
  function getStatusBadge(status: string): 'protected' | 'warning' | 'danger' | 'info' | 'default' {
    switch (status) {
      case 'pending': return 'warning';
      case 'ready': return 'protected';
      case 'downloaded': return 'default';
      case 'expired': return 'danger';
      case 'failed': return 'danger';
      case 'confirmed': return 'warning';
      case 'processing': return 'info';
      case 'completed': return 'protected';
      case 'cancelled': return 'default';
      default: return 'default';
    }
  }
  onMount(() => {
    void loadData();
  });
</script>
<div class="glass-content" style="max-width: 900px; margin: 0 auto;">
  <div class="glass-action-row" style="align-items: center; gap: var(--glass-space-3); margin-bottom: var(--glass-space-6);">
    <Button variant="ghost" size="sm" onclick={onBack}>
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <path d="M19 12H5M12 19l-7-7 7-7" />
      </svg>
      Back
    </Button>
    <div>
      <h1 style="margin: 0; font-size: var(--glass-type-2xl); font-weight: var(--glass-weight-semibold); color: var(--glass-text-primary);">Privacy settings</h1>
      <p style="margin: 2px 0 0; font-size: var(--glass-type-base); color: var(--glass-text-secondary);">{tenantName}</p>
    </div>
  </div>
  {#if loading}
    <div style="display: flex; flex-direction: column; align-items: center; justify-content: center; min-height: 300px; gap: var(--glass-space-4); color: var(--glass-text-secondary);" aria-busy="true">
      <Skeleton lines={8} label="Loading privacy settings" />
    </div>
  {:else if error}
    <div class="glass-notice glass-notice--warning" role="alert">{error}</div>
  {:else}
    <div>
      <Tabs
        tabs={[
          { id: 'collection', label: 'Data collected' },
          { id: 'sharing', label: 'Data sharing' },
          { id: 'retention', label: 'Retention' },
          { id: 'export', label: 'Export data' },
          { id: 'deletion', label: 'Delete account' },
          { id: 'consent', label: 'Consent history' },
        ]}
        active={activeTab}
        onchange={(id) => activeTab = id as Tab}
      />
      {#if activeTab === 'collection'}
      <Card heading="What data we collect" subheading="Review and control the categories of data collected from your devices. Required categories cannot be disabled.">
        <div style="display: flex; flex-direction: column; gap: var(--glass-space-4);">
          {#each dataCollectionCategories as cat (cat.key)}
            <div style="display: flex; align-items: center; justify-content: space-between; gap: var(--glass-space-4);">
              <div style="display: flex; flex-direction: column; gap: 4px; flex: 1;">
                <strong style="font-size: var(--glass-type-base); color: var(--glass-text-primary);">{cat.label}</strong>
                <span style="font-size: var(--glass-type-sm); color: var(--glass-text-secondary);">{cat.description}</span>
                {#if cat.required}
                  <Badge tone="default">Required</Badge>
                {/if}
              </div>
              <Toggle
                id={`privacy-collection-${cat.key}`}
                label={cat.label}
                bind:checked={collectionForm[cat.key]}
                disabled={cat.required}
              />
            </div>
          {/each}
        </div>
        <div style="margin-top: var(--glass-space-6); padding-top: var(--glass-space-4); border-top: 1px solid var(--glass-border-subtle);">
          <Button variant="primary" onclick={saveSettings} loading={saveStatus === 'saving'} disabled={saveStatus === 'saving' || dataCollectionUnchanged}>
            {saveStatus === 'saving' ? 'Saving...' : saveStatus === 'saved' ? 'Saved' : 'Save changes'}
          </Button>
          {#if saveStatus === 'error' && activeTab === 'collection'}
            <div class="glass-notice glass-notice--warning" role="alert">{error}</div>
          {/if}
        </div>
      </Card>
    {:else if activeTab === 'sharing'}
      <Card heading="Data sharing with third parties" subheading="Control how your data is shared with integrated services. Disabling may limit functionality.">
        <div style="display: flex; flex-direction: column; gap: var(--glass-space-4);">
          {#each dataSharingCategories as cat (cat.key)}
            <div style="display: flex; align-items: center; justify-content: space-between; gap: var(--glass-space-4);">
              <div style="display: flex; flex-direction: column; gap: 4px; flex: 1;">
                <strong style="font-size: var(--glass-type-base); color: var(--glass-text-primary);">{cat.label}</strong>
                <span style="font-size: var(--glass-type-sm); color: var(--glass-text-secondary);">{cat.description}</span>
              </div>
              <Toggle
                id={`privacy-sharing-${cat.key}`}
                label={cat.label}
                bind:checked={sharingForm[cat.key]}
              />
            </div>
          {/each}
        </div>
        <div style="margin-top: var(--glass-space-6); padding-top: var(--glass-space-4); border-top: 1px solid var(--glass-border-subtle);">
          <Button variant="primary" onclick={saveSettings} loading={saveStatus === 'saving'} disabled={saveStatus === 'saving' || dataSharingUnchanged}>
            {saveStatus === 'saving' ? 'Saving...' : saveStatus === 'saved' ? 'Saved' : 'Save changes'}
          </Button>
          {#if saveStatus === 'error' && activeTab === 'sharing'}
            <div class="glass-notice glass-notice--warning" role="alert">{error}</div>
          {/if}
        </div>
      </Card>
    {:else if activeTab === 'retention'}
      <Card heading="Data retention periods" subheading="How long we keep different types of data. Custom overrides require MSP approval.">
        <div style="overflow-x: auto;">
          <table class="glass-table">
            <caption class="glass-visually-hidden">Data retention periods with default and custom settings</caption>
            <thead>
              <tr>
                <th scope="col">Data category</th>
                <th scope="col">Default retention</th>
                <th scope="col">Your setting</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>Account &amp; subscription</td>
                <td>Life of account + 30 days after deletion</td>
                <td>{settings.retention_override.account ?? 'Default'}</td>
              </tr>
              <tr>
                <td>Device inventory &amp; posture</td>
                <td>Life of device + 90 days</td>
                <td>{settings.retention_override.devices ?? 'Default'}</td>
              </tr>
              <tr>
                <td>Threat detections</td>
                <td>1 year</td>
                <td>{settings.retention_override.threats ?? 'Default'}</td>
              </tr>
              <tr>
                <td>Web filtering blocks (per-user)</td>
                <td>30 days</td>
                <td>{settings.retention_override.web_blocks ?? 'Default (30 days)'}</td>
              </tr>
              <tr>
                <td>Audit logs</td>
                <td>7 years</td>
                <td>{settings.retention_override.audit ?? 'Default (7 years)'}</td>
              </tr>
              <tr>
                <td>Backups</td>
                <td>90 days after account deletion</td>
                <td>{settings.retention_override.backups ?? 'Default (90 days)'}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <div style="margin-top: var(--glass-space-4);">
          <p style="margin: 0; font-size: var(--glass-type-sm); color: var(--glass-text-secondary);">Custom retention periods require MSP approval. Contact your provider to request changes.</p>
        </div>
      </Card>
    {:else if activeTab === 'export'}
      <Card heading="Export your data" subheading="Download a complete JSON export of all data associated with your family account.">
        <div style="margin-bottom: var(--glass-space-4);">
          <Button variant="primary" onclick={createExportRequest} loading={exportStatus === 'requesting'} disabled={exportStatus === 'requesting' || exportRequests.some(r => r.status === 'pending')}>
            {exportStatus === 'requesting' ? 'Requesting...' : exportStatus === 'requested' ? 'Requested' : exportRequests.some(r => r.status === 'pending') ? 'Export in progress...' : 'Request data export'}
          </Button>
          {#if exportStatus === 'error'}
            <div class="glass-notice glass-notice--warning" role="alert">{error}</div>
          {/if}
        </div>
        {#if exportRequests.length > 0}
          <div style="margin-top: var(--glass-space-6);">
            <h3 style="margin: 0 0 var(--glass-space-3); font-size: var(--glass-type-base); font-weight: var(--glass-weight-semibold); color: var(--glass-text-primary);">Recent exports</h3>
            <table class="glass-table">
              <caption class="glass-visually-hidden">Recent export requests with status, expiry, size, and actions</caption>
              <thead>
                <tr>
                  <th scope="col">Requested</th>
                  <th scope="col">Status</th>
                  <th scope="col">Expires</th>
                  <th scope="col">Size</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {#each exportRequests as req (req.id)}
                  <tr>
                    <td>{formatDate(req.created_at)}</td>
                    <td><Badge tone={getStatusBadge(req.status)}>{req.status}</Badge></td>
                    <td>{formatDate(req.expires_at)}</td>
                    <td>{req.file_size_bytes ? (req.file_size_bytes / 1024 / 1024).toFixed(1) + ' MB' : '—'}</td>
                    <td>
                      {#if req.status === 'ready'}
                        <Button variant="secondary" size="sm" onclick={() => {
                          const url = `/api/v1/clients/${tenantId}/data-export/${req.id}/download`;
                          const link = document.createElement('a');
                          link.href = url;
                          link.download = '';
                          document.body.appendChild(link);
                          link.click();
                          document.body.removeChild(link);
                        }}>Download</Button>
                      {/if}
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </Card>
    {:else if activeTab === 'deletion'}
      <Card heading="Delete your account" subheading="This action cannot be easily undone. Your data will be permanently erased 30 days after confirmation. You can cancel during the 30-day grace period.">
        <div style="margin-bottom: var(--glass-space-4);">
          <Button variant="danger" onclick={createDeletionRequest} loading={deletionStatus === 'requesting'} disabled={deletionStatus === 'requesting' || deletionRequests.some(r => r.status === 'pending' || r.status === 'confirmed')}>
            {deletionStatus === 'requesting' ? 'Requesting...' : deletionStatus === 'requested' ? 'Requested' : deletionRequests.some(r => r.status === 'pending' || r.status === 'confirmed') ? 'Deletion scheduled' : 'Request account deletion'}
          </Button>
          {#if deletionStatus === 'error'}
            <div class="glass-notice glass-notice--warning" role="alert">{error}</div>
          {/if}
        </div>
        {#if deletionRequests.length > 0}
          <div style="margin-top: var(--glass-space-6);">
            <h3 style="margin: 0 0 var(--glass-space-3); font-size: var(--glass-type-base); font-weight: var(--glass-weight-semibold); color: var(--glass-text-primary);">Deletion requests</h3>
            <table class="glass-table">
              <caption class="glass-visually-hidden">Deletion requests with status, scheduled erasure, and actions</caption>
              <thead>
                <tr>
                  <th scope="col">Requested</th>
                  <th scope="col">Status</th>
                  <th scope="col">Scheduled erasure</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {#each deletionRequests as req (req.id)}
                  <tr>
                    <td>{formatDate(req.created_at)}</td>
                    <td><Badge tone={getStatusBadge(req.status)}>{req.status}</Badge></td>
                    <td>{req.scheduled_erasure_at ? formatDate(req.scheduled_erasure_at) : '—'}</td>
                    <td>
                      {#if req.status === 'pending' || req.status === 'confirmed'}
                        <Button variant="secondary" size="sm" onclick={() => cancelDeletionRequest(req.id)} loading={deletionStatus === 'cancelling'} disabled={deletionStatus === 'cancelling'}>
                          {deletionStatus === 'cancelling' ? 'Cancelling...' : deletionStatus === 'cancelled' ? 'Cancelled' : 'Cancel'}
                        </Button>
                      {/if}
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </Card>
    {:else if activeTab === 'consent'}
      <Card heading="Consent history" subheading="Record of when you accepted terms and privacy policies.">
        {#if consentRecords.length === 0}
          <p class="glass-text-secondary">No consent records found.</p>
        {:else}
          <table class="glass-table">
            <caption class="glass-visually-hidden">Consent history with date, type, version, and IP address</caption>
            <thead>
              <tr>
                <th scope="col">Date</th>
                <th scope="col">Type</th>
                <th scope="col">Version</th>
                <th scope="col">IP address</th>
              </tr>
            </thead>
            <tbody>
              {#each consentRecords as c (c.id)}
                <tr>
                  <td>{formatDate(c.accepted_at)}</td>
                  <td><Badge tone="default">{c.kind}</Badge></td>
                  <td>{c.version}</td>
                  <td>{c.ip_address || '—'}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        {/if}
      </Card>
    {/if}
    </div>
  {/if}
  </div>
