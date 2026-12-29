<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { ruruApi, type ApiHomeCustomer, type ApiAlert, type ApiDevice } from '../lib/api';
  import { Button, Card, PageHeader, Tabs, Input, Skeleton, InstallerGenerateModal } from '../lib/ui';
  import help from '../lib/help/home-customer';

  interface Props {
    customer: ApiHomeCustomer;
    onBack: () => void;
  }

  let { customer, onBack }: Props = $props();

  let installerModalOpen = $state(false);

  function openInstaller(): void {
    installerModalOpen = true;
  }

  type CustomerTab = 'overview' | 'devices' | 'alerts' | 'settings';
  let activeTab = $state<CustomerTab>('overview');

  let devices = $state<ApiDevice[]>([]);
  let alerts = $state<ApiAlert[]>([]);
  let loadingDevices = $state(false);
  let loadingAlerts = $state(false);
  let supportNotes = $derived(customer.support_notes ?? '');
  let savingNotes = $state(false);
  let notesError = $state('');
  let licenceExpiryDate = $derived(customer.licence_expires_at ? new Date(customer.licence_expires_at).toISOString().split('T')[0] : '');

  async function loadDevices(): Promise<void> {
    loadingDevices = true;
    try {
      const res = await ruruApi.listDevices(customer.id);
      devices = res.devices ?? [];
    } catch {
      devices = [];
    } finally {
      loadingDevices = false;
    }
  }

  async function loadAlerts(): Promise<void> {
    loadingAlerts = true;
    try {
      const res = await ruruApi.listAlerts(customer.id);
      alerts = res.alerts ?? [];
    } catch {
      alerts = [];
    } finally {
      loadingAlerts = false;
    }
  }

  async function saveSupportNotes(): Promise<void> {
    savingNotes = true;
    notesError = '';
    try {
      await ruruApi.saveClientMSPNotes(customer.id, supportNotes);
      customer.support_notes = supportNotes;
    } catch (err) {
      notesError = err instanceof Error ? err.message : 'Failed to save notes.';
    } finally {
      savingNotes = false;
    }
  }

  function formatRelativeTime(iso: string): string {
    const date = new Date(iso);
    const now = new Date();
    const diffMs = now.getTime() - date.getTime();
    const diffMins = Math.floor(diffMs / 60000);
    const diffHours = Math.floor(diffMs / 3600000);
    const diffDays = Math.floor(diffMs / 86400000);
    if (diffMins < 1) return 'Just now';
    if (diffMins < 60) return `${diffMins}m ago`;
    if (diffHours < 24) return `${diffHours}h ago`;
    return `${diffDays}d ago`;
  }

  function licenceStatusBadge(status: string): string {
    switch (status) {
      case 'active':
        return 'badge badge-ok';
      case 'trial':
        return 'badge badge-warn';
      case 'expired':
        return 'badge badge-danger';
      case 'cancelled':
        return 'badge badge-muted';
      default:
        return 'badge badge-muted';
    }
  }

  function deviceStatusBadge(online: boolean): string {
    return online ? 'badge badge-ok' : 'badge badge-muted';
  }

  // Load data when tab changes
  $effect(() => {
    if (activeTab === 'devices' && !loadingDevices && devices.length === 0) {
      void loadDevices();
    } else if (activeTab === 'alerts' && !loadingAlerts && alerts.length === 0) {
      void loadAlerts();
    }
  });
</script>

<!-- Breadcrumbs -->
<nav class="glass-breadcrumbs" aria-label="Breadcrumb">
  <ol>
    <li><a href="#/home" onclick={onBack}>Home</a></li>
    <li class="separator" aria-hidden="true">/</li>
    <li><span aria-current="page">{customer.name}</span></li>
    <li class="separator" aria-hidden="true">/</li>
    <li>
      <span aria-current="page">
        {activeTab === 'overview' ? 'Overview' :
         activeTab === 'devices' ? 'Devices' :
         activeTab === 'alerts' ? 'Alerts' :
         'Settings'}
      </span>
    </li>
  </ol>
</nav>

<PageHeader title={customer.name} detail={`${customer.country} · {customer.device_count} devices · {customer.licence_status} licence`} {help}>
  {#snippet actions()}
    <div class="action-row">
      <Button variant="secondary" onclick={onBack}>Back to Home</Button>
    </div>
  {/snippet}
</PageHeader>

<div class="tabs-container">
  <Tabs
    tabs={[
      { id: 'overview', label: 'Overview' },
      { id: 'devices', label: `Devices (${customer.device_count})` },
      { id: 'alerts', label: `Alerts (${customer.alerts?.length ?? 0})` },
      { id: 'settings', label: 'Settings' },
    ]}
    active={activeTab}
    onchange={(id) => activeTab = id as CustomerTab}
  />
</div>

{#if activeTab === 'overview'}
  <section class="customer-stats">
    <Card>
      <div class="metric-value">{customer.online_count} / {customer.device_count}</div>
      <div class="metric-label">Devices online</div>
    </Card>
    <Card>
      <div class="metric-value">{customer.measured_device_count > 0 ? `${customer.posture_score}/100` : 'Not measured yet'}</div>
      <div class="metric-label">Family security score</div>
      {#if customer.measured_device_count > 0}
        <div class="score-explanation">
          {customer.posture_score >= 80
            ? 'Your devices are well protected. Most security controls are passing.'
            : customer.posture_score >= 60
              ? 'Some security controls need attention. Your IT provider can help fix them.'
              : 'Several security controls need attention. Contact your IT provider for help.'}
        </div>
      {:else}
        <div class="score-explanation">Security score will appear after devices report their first checks.</div>
      {/if}
    </Card>
    <Card>
      <div class="metric-value">
        <span class={licenceStatusBadge(customer.licence_status)}>
          {customer.licence_status}
        </span>
      </div>
      <div class="metric-label">Licence status</div>
    </Card>
    <Card>
      <div class="metric-value">{customer.alerts?.length ?? 0}</div>
      <div class="metric-label">Open alerts</div>
    </Card>
  </section>

  <section class="card">
    <h3>Install Ruru Security</h3>
    <p class="card-desc">Add a computer to this family. Generates a single use enrolment token that expires in 60 minutes. Copy the token and the install command and give them to the family member setting up the computer.</p>
    <div class="action-row">
      <Button variant="primary" onclick={openInstaller}>Generate installer</Button>
    </div>
  </section>

  <section class="card">
    <h3>Subscription</h3>
    <div class="subscription-info">
      <div class="info-row">
        <strong>Provider:</strong>
        <span>{customer.subscription_provider || 'Not set'}</span>
      </div>
      <div class="info-row">
        <strong>Status:</strong>
        <span class={licenceStatusBadge(customer.licence_status)}>{customer.licence_status}</span>
      </div>
      {#if customer.licence_expires_at}
        <div class="info-row">
          <strong>Expires:</strong>
          <span>{new Date(customer.licence_expires_at).toLocaleDateString()}</span>
        </div>
      {/if}
      {#if customer.subscription_reference}
        <div class="info-row">
          <strong>Reference:</strong>
          <code>{customer.subscription_reference}</code>
        </div>
      {/if}
    </div>
  </section>

  <section class="card">
    <h3>Contact</h3>
    <div class="info-row">
      <strong>Email:</strong>
      <span>{customer.contact_email}</span>
    </div>
    <div class="info-row">
      <strong>Country:</strong>
      <span>{customer.country}</span>
    </div>
    <div class="info-row">
      <strong>Created:</strong>
      <span>{new Date(customer.created_at).toLocaleDateString()}</span>
    </div>
  </section>

  <section class="card">
    <h3>Support notes</h3>
    {#if customer.support_notes}
      <div class="notes-display">{customer.support_notes}</div>
    {:else}
      <div class="muted">No support notes yet.</div>
    {/if}
  </section>
{:else if activeTab === 'devices'}
  <section class="card">
    <h3>Devices ({customer.device_count})</h3>
    {#if loadingDevices}
      <Skeleton lines={6} label="Loading devices" />
    {:else if devices.length === 0}
      <div class="notice">No devices enrolled yet.</div>
    {:else}
      <table class="data-table">
        <thead>
          <tr>
            <th>Device</th>
            <th>Status</th>
            <th>Score</th>
            <th>Last seen</th>
          </tr>
        </thead>
        <tbody>
          {#each devices as dev (dev.id)}
            <tr>
              <td>
                <div><strong>{dev.hostname}</strong></div>
                <div class="meta-line">{dev.os_name || 'Unknown OS'} {dev.os_version}</div>
              </td>
              <td><span class={deviceStatusBadge(dev.online)}>{dev.online ? 'Online' : 'Offline'}</span></td>
              <td>{dev.posture_measured ? `${dev.posture_score}/100` : 'Not measured'}</td>
              <td>{dev.last_seen ? formatRelativeTime(dev.last_seen) : 'Never'}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/if}
  </section>
{:else if activeTab === 'alerts'}
  <section class="card">
    <h3>Alerts</h3>
    {#if loadingAlerts}
      <Skeleton lines={6} label="Loading alerts" />
    {:else if alerts.length === 0}
      <div class="notice notice-ok">No alerts for this family.</div>
    {:else}
      <table class="data-table">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Device</th>
            <th>Title</th>
            <th>Time</th>
          </tr>
        </thead>
        <tbody>
          {#each alerts as alert (alert.id)}
            <tr>
              <td>
                <span class={alert.severity === 'critical' ? 'badge badge-danger' : alert.severity === 'high' ? 'badge badge-warn' : 'badge badge-muted'}>
                  {alert.severity}
                </span>
              </td>
              <td>{alert.device_name || 'Unknown device'}</td>
              <td>{alert.title}</td>
              <td>{formatRelativeTime(alert.created_at)}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/if}
  </section>
{:else if activeTab === 'settings'}
  <section class="card">
    <h3>Support notes</h3>
    <p class="card-desc">Internal notes for MSP administrators. Not visible to the Home customer.</p>
    <textarea
      class="notes-textarea"
      bind:value={supportNotes}
      placeholder="Add support notes for this family..."
      rows={6}
    ></textarea>
    {#if notesError}
      <div class="notice notice-warn" role="alert">{notesError}</div>
    {/if}
    <div class="action-row">
      <Button variant="secondary" onclick={saveSupportNotes} loading={savingNotes}>
        {savingNotes ? 'Saving...' : 'Save notes'}
      </Button>
    </div>
  </section>

  <section class="card">
    <h3>Licence management</h3>
    <p class="card-desc">Update licence status and expiry. Changes take effect on next device check-in.</p>
    <div class="form-grid">
      <div class="form-field">
        <label for="licence-status">Licence status</label>
        <select id="licence-status" class="form-select" bind:value={customer.licence_status}>
          <option value="trial">Trial</option>
          <option value="active">Active</option>
          <option value="expired">Expired</option>
          <option value="cancelled">Cancelled</option>
        </select>
      </div>
      <div class="form-field">
        <label for="licence-expiry">Expiry date</label>
        <Input
          id="licence-expiry"
          label="Expiry date"
          type="date"
          bind:value={licenceExpiryDate}
        />
      </div>
      <div class="form-field">
        <label for="subscription-provider">Provider</label>
        <Input id="subscription-provider" label="Provider" bind:value={customer.subscription_provider} placeholder="e.g., Stripe, Paddle, Manual" />
      </div>
      <div class="form-field">
        <label for="subscription-reference">Reference</label>
        <Input id="subscription-reference" label="Reference" bind:value={customer.subscription_reference} placeholder="External subscription ID" />
      </div>
    </div>
    <div class="action-row">
      <Button variant="secondary" onclick={() => {
        const expiresAt = licenceExpiryDate ? new Date(licenceExpiryDate).toISOString() : undefined;
        ruruApi.updateHomeCustomer?.(customer.id, {
          licence_status: customer.licence_status,
          licence_expires_at: expiresAt,
          subscription_provider: customer.subscription_provider,
        });
      }}>Update licence</Button>
    </div>
  </section>
{/if}

{#if installerModalOpen}
  <InstallerGenerateModal
    open={installerModalOpen}
    clientId={customer.id}
    clientName={customer.name}
    onclose={() => { installerModalOpen = false; }}
  />
{/if}

<style>
  .customer-stats {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: var(--ui-space-4);
    margin-bottom: var(--ui-space-5);
  }
  .customer-stats :global(.ui-card) {
    padding: var(--ui-space-5);
  }
  @media (max-width: 900px) {
    .customer-stats {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }
  @media (max-width: 520px) {
    .customer-stats {
      grid-template-columns: 1fr;
    }
  }
  .metric-value {
    font-size: var(--ui-type-32);
    font-weight: 700;
    color: var(--ui-neutral-900);
    line-height: 1.2;
  }
  .metric-label {
    font-size: var(--ui-type-14);
    color: var(--ui-neutral-600);
    margin-top: var(--ui-space-1);
  }
  .subscription-info,
  .info-row {
    display: flex;
    flex-direction: column;
    gap: var(--ui-space-1);
  }
  .info-row {
    flex-direction: row;
    align-items: center;
    gap: var(--ui-space-3);
    padding: var(--ui-space-2) 0;
    border-bottom: 1px solid var(--ui-neutral-100);
  }
  .info-row:last-child {
    border-bottom: none;
  }
  .info-row strong {
    min-width: 120px;
    color: var(--ui-neutral-700);
  }
  .info-row code {
    background: var(--ui-neutral-100);
    padding: 2px 6px;
    border-radius: var(--ui-radius-sm);
    font-size: var(--ui-type-13);
  }
  .notes-display {
    white-space: pre-wrap;
    background: var(--ui-neutral-50);
    padding: var(--ui-space-3);
    border-radius: var(--ui-radius-sm);
    font-size: var(--ui-type-14);
  }
  .notes-textarea {
    width: 100%;
    padding: var(--ui-space-3);
    border: 1px solid var(--ui-neutral-300);
    border-radius: var(--ui-radius-sm);
    font: inherit;
    font-size: var(--ui-type-14);
    resize: vertical;
    margin-bottom: var(--ui-space-3);
  }
  .form-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
    gap: var(--ui-space-4);
    margin-bottom: var(--ui-space-4);
  }
  .form-field {
    display: flex;
    flex-direction: column;
    gap: var(--ui-space-1);
  }
  .form-field label {
    font-size: var(--ui-type-13);
    font-weight: 500;
    color: var(--ui-neutral-700);
  }
  .form-select {
    padding: var(--ui-space-2) var(--ui-space-3);
    border: 1px solid var(--ui-neutral-300);
    border-radius: var(--ui-radius-sm);
    font: inherit;
    font-size: var(--ui-type-14);
  }
  .action-row {
    display: flex;
    gap: var(--ui-space-3);
    margin-top: var(--ui-space-4);
  }
  .muted {
    color: var(--ui-neutral-500);
  }
  .notice {
    padding: var(--ui-space-3) var(--ui-space-4);
    border-radius: var(--ui-radius-sm);
    font-size: var(--ui-type-14);
  }
  .notice-ok { background: var(--ui-good); color: white; }
  .notice-warn { background: var(--ui-critical); color: white; }
  .glass-breadcrumbs {
    display: flex;
    align-items: center;
    gap: var(--glass-space-2);
    padding: var(--glass-space-3) 0;
    font-size: var(--glass-type-sm);
    color: var(--glass-text-muted);
  }
  .glass-breadcrumbs ol {
    display: flex;
    align-items: center;
    gap: var(--glass-space-2);
    margin: 0;
    padding: 0;
    list-style: none;
  }
  .glass-breadcrumbs a {
    color: var(--glass-aurora-teal);
    text-decoration: none;
  }
  .glass-breadcrumbs a:hover {
    text-decoration: underline;
  }
  .glass-breadcrumbs .separator {
    color: var(--glass-text-muted);
  }
  .glass-breadcrumbs [aria-current="page"] {
    color: var(--glass-text-primary);
    font-weight: var(--glass-weight-medium);
  }
  .tabs-container {
    margin-top: var(--ui-space-2);
  }
  .data-table {
    width: 100%;
    border-collapse: collapse;
    font-size: var(--ui-type-14);
  }
  .data-table th,
  .data-table td {
    padding: var(--ui-space-3);
    border-bottom: 1px solid var(--ui-neutral-200);
    text-align: left;
  }
  .data-table th {
    font-weight: 600;
    color: var(--ui-neutral-700);
    background: var(--ui-neutral-50);
    white-space: nowrap;
  }
  .data-table tr:last-child td {
    border-bottom: none;
  }
.card-desc {
    color: var(--ui-neutral-600);
    margin-bottom: var(--ui-space-4);
    font-size: var(--ui-type-14);
  }
  .score-explanation {
    font-size: var(--ui-type-13);
    color: var(--ui-neutral-600);
    margin-top: var(--ui-space-2);
    padding-top: var(--ui-space-2);
    border-top: 1px solid var(--ui-neutral-200);
  }
</style>