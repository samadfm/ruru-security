<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import type { ApiAlert, ApiDevice } from '../lib/api';
  import { severityLabel } from '../lib/types';
  import { Button, Card, Drawer, EmptyState, InfoTip, PageHeader, Skeleton, StatusPill, Table } from '../lib/ui';
  import help from '../lib/help/alerts';

  interface Props {
    clientId: string;
    alerts: ApiAlert[];
    devices: ApiDevice[];
    loading?: boolean;
    error?: string;
    smtpConfigured?: boolean;
    onOpenSettings?: () => void;
    onOpenDevice: (id: string) => void;
    onAck: (clientId: string, alertId: string) => Promise<void>;
    onRefresh: () => Promise<void>;
  }

  let { clientId, alerts, devices, loading = false, error = '', smtpConfigured = true, onOpenSettings, onOpenDevice, onAck, onRefresh }: Props = $props();
  let filter = $state<'open' | 'all'>('open');
  let sortKey = $state('created_at');
  let ascending = $state(false);
  let selected = $state<ApiAlert | null>(null);
  let ackBusy = $state(false);
  let actionError = $state('');

  const visible = $derived.by(() => {
    const items = alerts.filter((alert) => filter === 'all' || !alert.acknowledged);
    return [...items].sort((left, right) => {
      const a = sortValue(left, sortKey);
      const b = sortValue(right, sortKey);
      return a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' }) * (ascending ? 1 : -1);
    });
  });
  const deviceNames = $derived(new Map(devices.map((device) => [device.id, device.hostname])));
  const rows = $derived(visible.map((alert) => ({
    id: alert.id,
    severity: severityLabel(alert.severity),
    title: alert.title,
    client: 'Current Client',
    device: alert.device_id ? alert.device_name || deviceNames.get(alert.device_id) || alert.device_id : 'All devices',
    created_at: timeAgo(alert.created_at),
  })));
  const columns = [
    { key: 'severity', label: 'Severity', sortable: true },
    { key: 'title', label: 'Alert', sortable: true },
    { key: 'client', label: 'Client', sortable: true },
    { key: 'device', label: 'Device', sortable: true },
    { key: 'created_at', label: 'Time', sortable: true, nowrap: true },
  ];

  function sortValue(alert: ApiAlert, key: string): string {
    if (key === 'severity') return alert.severity;
    if (key === 'title') return alert.title;
    if (key === 'client') return alert.tenant_id;
    if (key === 'device') return alert.device_name || (alert.device_id ? deviceNames.get(alert.device_id) || alert.device_id : '');
    return alert.created_at;
  }

  function sortBy(key: string): void {
    if (sortKey === key) ascending = !ascending;
    else { sortKey = key; ascending = true; }
  }

  function timeAgo(value: string): string {
    const date = new Date(value);
    const elapsed = Date.now() - date.getTime();
    if (Number.isNaN(elapsed)) return value;
    const minutes = Math.max(0, Math.floor(elapsed / 60000));
    if (minutes < 1) return 'Just now';
    if (minutes < 60) return `${minutes} min ago`;
    const hours = Math.floor(minutes / 60);
    if (hours < 24) return `${hours} hr ago`;
    const days = Math.floor(hours / 24);
    return `${days} day${days === 1 ? '' : 's'} ago`;
  }

  function selectAlert(alert: ApiAlert): void {
    selected = alert;
    actionError = '';
  }

  async function acknowledge(alert: ApiAlert): Promise<void> {
    ackBusy = true;
    actionError = '';
    try {
      await onAck(clientId, alert.id);
      selected = null;
    } catch (err) {
      actionError = err instanceof Error ? err.message : 'Could not acknowledge this alert.';
    } finally {
      ackBusy = false;
    }
  }
</script>

<div class="alerts-page">
  <PageHeader title="Alerts" detail="Review and track security events for this Client." {help}>
    {#snippet actions()}
      <Button variant="secondary" loading={loading} onclick={() => void onRefresh()}>Refresh</Button>
    {/snippet}
  </PageHeader>

  <Card>
    <div class="alerts-toolbar">
      <div class="filter-group" role="group" aria-label="Filter alerts">
        <InfoTip text="Open shows alerts not yet acknowledged. All also includes alerts that have been acknowledged." />
        <button type="button" class="glass-button glass-button--ghost glass-button--sm" aria-pressed={filter === 'open'} onclick={() => (filter = 'open')}>Open <span>{alerts.filter((a) => !a.acknowledged).length}</span></button>
        <button type="button" class="glass-button glass-button--ghost glass-button--sm" aria-pressed={filter === 'all'} onclick={() => (filter = 'all')}>All <span>{alerts.length}</span></button>
      </div>
      <p>{visible.length} alert{visible.length === 1 ? '' : 's'}</p>
    </div>
    {#if loading && alerts.length === 0}
      <Skeleton lines={5} label="Loading alerts" />
    {:else if error && alerts.length === 0}
      <EmptyState title="Alerts could not load" detail={error}>
        {#snippet action()}<Button variant="secondary" onclick={() => void onRefresh()}>Try again</Button>{/snippet}
      </EmptyState>
    {:else}
      {#if error}<p class="inline-error" role="status">{error} <Button variant="secondary" onclick={() => void onRefresh()}>Try again</Button></p>{/if}
      {#if visible.length === 0}
        <EmptyState title={filter === 'open' ? 'No open alerts' : 'No alerts yet'} detail="New security alerts for this Client will appear here." />
      {:else}
        <Table {columns} {rows} caption="Security alerts with severity, title, Client, device, and time" onSort={sortBy}>
          {#snippet cell(row, key)}
            {@const alert = visible.find((item) => item.id === row.id)}
            {#if key === 'severity' && alert}
              <StatusPill tone={alert.severity === 'critical' || alert.severity === 'high' ? 'critical' : alert.severity === 'medium' ? 'warning' : 'info'}>{row[key]}</StatusPill>
            {:else if key === 'title' && alert}
              <button class="alert-title" type="button" onclick={() => void selectAlert(alert)}>{alert.title}</button>
              {#if alert.acknowledged}<span class="ack-label">Acknowledged</span>{/if}
            {:else if key === 'device' && alert?.device_id}
              <button class="device-link" type="button" onclick={() => void onOpenDevice(alert.device_id!)}>{row[key]}</button>
            {:else}{row[key] ?? ''}{/if}
          {/snippet}
        </Table>
      {/if}
    {/if}
  </Card>

  <Drawer open={selected !== null} title="Alert details" onclose={() => (selected = null)}>
    {#if selected}
      <div class="alert-detail">
        <StatusPill tone={selected.severity === 'critical' || selected.severity === 'high' ? 'critical' : selected.severity === 'medium' ? 'warning' : 'info'}>{severityLabel(selected.severity)}</StatusPill>
        <h3>{selected.title}</h3>
        <p>{selected.detail}</p>
        <dl>
          <div><dt>Client</dt><dd>Current Client</dd></div>
          <div><dt>Device</dt><dd>{selected.device_name || (selected.device_id ? deviceNames.get(selected.device_id) || selected.device_id : 'All devices')}</dd></div>
          <div><dt>Category</dt><dd>{selected.category}</dd></div>
          <div><dt>First seen</dt><dd><time datetime={selected.created_at}>{new Date(selected.created_at).toLocaleString()}</time></dd></div>
          <div><dt>Status</dt><dd>{selected.acknowledged ? 'Acknowledged' : 'Open'}</dd></div>
        </dl>
        {#if !smtpConfigured}
    <div class="glass-notice glass-notice--warning" role="status">
      <span>Email is not set up yet. Connect an email account to receive alert notifications.</span>
      {#if onOpenSettings}
        <Button variant="secondary" onclick={onOpenSettings}>Set up email</Button>
      {/if}
    </div>
  {/if}
  {#if actionError}<p class="inline-error" role="alert">{actionError}</p>{/if}
        {#if selected.device_id}<Button variant="secondary" onclick={() => onOpenDevice(selected!.device_id!)}>View device</Button>{/if}
        {#if !selected.acknowledged}<Button loading={ackBusy} onclick={() => void acknowledge(selected!)}>Acknowledge alert</Button>{/if}
      </div>
    {/if}
  </Drawer>
</div>

<style>
  .alerts-page { display: grid; gap: var(--glass-space-4); color: var(--glass-text-primary); }
  .alerts-toolbar { display: flex; justify-content: space-between; align-items: center; gap: var(--glass-space-4); margin-bottom: var(--glass-space-4); flex-wrap: wrap; }
  .alerts-toolbar p { margin: 0; color: var(--glass-text-secondary); font-size: var(--glass-type-sm); }
  .filter-group { display: inline-flex; gap: var(--glass-space-1); padding: var(--glass-space-1); border-radius: var(--glass-radius-full); background: var(--glass-surface-fill-dense); flex-wrap: wrap; }
  .filter-group button { border: 0; border-radius: var(--glass-radius-full); padding: 8px 12px; background: transparent; color: var(--glass-text-secondary); cursor: pointer; font-size: var(--glass-type-sm); }
  .filter-group button[aria-pressed='true'] { background: var(--glass-surface-fill); color: var(--glass-text-primary); box-shadow: var(--glass-shadow-sm); font-weight: var(--glass-weight-semibold); }
  .filter-group span { margin-left: var(--glass-space-1); color: var(--glass-text-muted); }
  .alert-title, .device-link { padding: 0; border: 0; background: transparent; color: var(--glass-status-info); text-align: left; cursor: pointer; font: inherit; font-weight: var(--glass-weight-semibold); }
  .ack-label { display: block; margin-top: var(--glass-space-1); color: var(--glass-text-muted); font-size: var(--glass-type-xs); }
  .inline-error { color: var(--glass-status-danger); }
  .alert-detail { display: grid; justify-items: start; gap: var(--glass-space-4); margin-top: var(--glass-space-6); }
  .alert-detail h3, .alert-detail p { margin: 0; }
  .alert-detail h3 { font-size: var(--glass-type-xl); }
  .alert-detail p { line-height: 1.5; white-space: pre-wrap; }
  .alert-detail dl { width: 100%; display: grid; gap: var(--glass-space-3); margin: 0; }
  .alert-detail dl div { display: grid; grid-template-columns: 110px 1fr; gap: var(--glass-space-3); padding-bottom: var(--glass-space-3); border-bottom: 1px solid var(--glass-border-subtle); }
  .alert-detail dl div:last-child { border-bottom: none; padding-bottom: 0; }
  .alert-detail dt { color: var(--glass-text-muted); font-size: var(--glass-type-xs); }
  .alert-detail dd { margin: 0; font-size: var(--glass-type-base); overflow-wrap: anywhere; }
  @media (max-width: 700px) { .alerts-toolbar { align-items: flex-start; flex-direction: column; } }
</style>
