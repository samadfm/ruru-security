<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import ModuleStatusStrip from '../lib/ModuleStatusStrip.svelte';
  import { Button, Card, EmptyState, Input, PageHeader, Select, Skeleton, StatusPill, Table } from '../lib/ui';
  import help from '../lib/help/devices';
  import { isLinux } from '../lib/device';
  import { formatRelativeTime } from '../lib/time';
  import { performPasskeyStepUp, ruruApi, type ApiDevice } from '../lib/api';

  interface Props {
    clientId: string; devices: ApiDevice[]; loading?: boolean; error?: string;
    offlineOnly?: boolean;
    onOpenDevice: (id: string) => void; onAddDevices: () => void; onRefresh: () => Promise<void>;
  }
  let { clientId, devices, loading = false, error = '', offlineOnly = false, onOpenDevice, onAddDevices, onRefresh }: Props = $props();
  let query = $state(''); let actionBusyId = $state(''); let actionMsg = $state(''); let actionErr = $state(''); let statusFilter = $state<'all' | 'online' | 'offline' | 'pending'>('all');
  let sortKey = $state('hostname'); let sortAscending = $state(true);
  const pendingDevices = $derived(devices.filter((device) => device.status === 'pending'));
  const offlineDevices = $derived(devices.filter((device) => !device.online && device.status !== 'pending'));
  const statusOptions = [
    { value: 'all', label: 'All' },
    { value: 'online', label: 'Online' },
    { value: 'offline', label: 'Offline' },
    { value: 'pending', label: 'Pending approval' },
  ];
  const filtered = $derived.by(() => {
    let candidates = devices;
    if (offlineOnly) candidates = offlineDevices;
    if (statusFilter === 'pending') candidates = candidates.filter((device) => device.status === 'pending');
    else if (statusFilter === 'online') candidates = candidates.filter((device) => device.online && device.status !== 'pending');
    else if (statusFilter === 'offline') candidates = candidates.filter((device) => !device.online && device.status !== 'pending');
    const matches = candidates.filter((device) => `${device.hostname} ${device.primary_ip ?? ''} ${device.os_name} ${device.status}`.toLowerCase().includes(query.trim().toLowerCase()));
    return [...matches].sort((a, b) => {
      const left = sortValue(a, sortKey); const right = sortValue(b, sortKey);
      return (left.localeCompare(right, undefined, { numeric: true, sensitivity: 'base' })) * (sortAscending ? 1 : -1);
    });
  });
  const rows = $derived(filtered.map((device) => ({
    id: device.id, hostname: device.hostname, primary_ip: devicePrimaryAddress(device) || 'Pending sync',
    agent_version: device.agent_version || 'Not reported',
    last_seen: formatRelativeTime(device.last_seen),
    status: device.status === 'pending' ? 'Pending approval' : device.online ? 'Online' : device.status === 'active' ? 'Offline' : `Offline (${device.status})`,
    score: device.posture_measured ? `${device.posture_score}/100` : 'Not measured yet (Linux checks coming soon)',
    protection: isLinux(device) ? 'Linux (protection checks only)' : device.defender.real_time_protection ? 'Protected' : 'Needs check',
    modules: 'View modules',
  })));
  const columns = [
    { key: 'hostname', label: 'Hostname', sortable: true }, { key: 'primary_ip', label: 'Primary IP', sortable: true },
    { key: 'status', label: 'Status', sortable: true, nowrap: true }, { key: 'score', label: 'Score', sortable: true },
    { key: 'protection', label: 'Protection', sortable: true }, { key: 'agent_version', label: 'Agent version', sortable: true },
    { key: 'last_seen', label: 'Last seen', sortable: true, nowrap: true }, { key: 'modules', label: 'Modules' },
  ];

  function devicePrimaryAddress(device: ApiDevice): string {
    if (device.primary_ip) return device.primary_ip;
    const primaryNic = device.network?.find((nic) => nic.primary && !nic.virtual && nic.primary_ip);
    if (primaryNic?.primary_ip) return primaryNic.primary_ip;
    const firstPhysical = device.network?.find((nic) => !nic.virtual && nic.primary_ip);
    return firstPhysical?.primary_ip ?? '';
  }
  function sortValue(device: ApiDevice, key: string): string {
    switch (key) {
      case 'primary_ip': return devicePrimaryAddress(device);
      case 'status': return device.status === 'pending' ? 'Pending approval' : device.online ? 'Online' : device.status === 'active' ? 'Offline' : `Offline ${device.status}`;
      case 'score': return device.posture_measured ? String(device.posture_score).padStart(3, '0') : '';
      case 'protection': return isLinux(device) ? 'Linux protection checks only' : device.defender.real_time_protection ? 'Protected' : 'Needs check';
      case 'agent_version': return device.agent_version ?? '';
      case 'last_seen': return device.last_seen;
      default: return device.hostname;
    }
  }
  function sortBy(key: string): void {
    if (sortKey === key) sortAscending = !sortAscending;
    else { sortKey = key; sortAscending = true; }
  }
  function deviceByID(id: string): ApiDevice | undefined { return devices.find((device) => device.id === id); }
  function statusTone(device: ApiDevice): 'good' | 'warning' | 'critical' {
    if (device.status === 'pending') return 'warning';
    return device.online ? 'good' : 'critical';
  }
  function protectionTone(device: ApiDevice): 'good' | 'warning' | 'info' {
    if (isLinux(device)) return 'info';
    return device.defender.real_time_protection ? 'good' : 'warning';
  }
  async function approveDevice(device: ApiDevice): Promise<void> {
    const cid = device.tenant_id || clientId; if (!cid) return;
    actionBusyId = device.id; actionErr = ''; actionMsg = '';
    try {
      // Must match Go stepUpDeviceActionV1.
      const stepup = await performPasskeyStepUp('device.approve', { client_id: cid.trim(), device_id: device.id.trim() });
      await ruruApi.approveDevice(cid, device.id, stepup);
      actionMsg = `Approved ${device.hostname}. Protection modules will activate on its next 60 second sync.`;
      await onRefresh();
    } catch (err) { actionErr = err instanceof Error ? err.message : 'Failed to approve device.'; }
    finally { actionBusyId = ''; }
  }
  async function revokeDevice(device: ApiDevice): Promise<void> {
    const cid = device.tenant_id || clientId; if (!cid) return;
    actionBusyId = device.id; actionErr = ''; actionMsg = '';
    try {
      // Must match Go stepUpDeviceActionV1.
      const stepup = await performPasskeyStepUp('device.revoke', { client_id: cid.trim(), device_id: device.id.trim() });
      await ruruApi.revokeDevice(cid, device.id, stepup);
      actionMsg = `Revoked ${device.hostname}. Its mTLS certificate is now rejected by the Server.`;
      await onRefresh();
    } catch (err) { actionErr = err instanceof Error ? err.message : 'Failed to revoke device.'; }
    finally { actionBusyId = ''; }
  }
</script>

{#if pendingDevices.length > 0}
  <Card>
    <section class="pending-section" aria-labelledby="pending-heading">
      <div class="pending-copy">
        <p class="eyebrow">Needs review</p>
        <h2 id="pending-heading">{pendingDevices.length} device(s) waiting for admin approval</h2>
        <p>Pending devices receive no protection modules until approved below.</p>
      </div>
      <div class="pending-list">
        <Table columns={[{ key: 'hostname', label: 'Hostname' }, { key: 'os', label: 'OS' }, { key: 'actions', label: 'Actions' }]} rows={pendingDevices.map((device) => ({ hostname: device.hostname, os: `${device.os_name || 'Endpoint'} ${device.os_version}`, actions: 'Review device' }))} caption="Devices waiting for admin approval">
          {#snippet cell(row, key)}
            {#if key === 'actions'}{@const device = pendingDevices.find((item) => item.hostname === row.hostname)}{#if device}
              <div class="action-row">
                <Button variant="primary" loading={actionBusyId === device.id} onclick={() => void approveDevice(device)}>Approve</Button>
                <Button variant="secondary" disabled={actionBusyId === device.id} onclick={() => void revokeDevice(device)}>Reject &amp; Revoke</Button>
              </div>
            {/if}{:else}{row[key] ?? ''}{/if}
          {/snippet}
        </Table>
      </div>
    </section>
  </Card>
{/if}

<PageHeader title="Enrolled Endpoints" detail={offlineOnly ? `${filtered.length} offline device(s)` : `${devices.length} enrolled`} {help}>
  {#snippet actions()}<Button onclick={onAddDevices}>Add devices</Button>{/snippet}
</PageHeader>

<Card>
  {#if actionMsg}<p class="glass-notice glass-notice--success" role="status">{actionMsg}</p>{/if}
  {#if actionErr}<p class="glass-notice glass-notice--warning" role="alert">{actionErr}</p>{/if}
  <div class="device-toolbar">
    <Input id="dev-filter" label="Search devices" type="search" help="Search by hostname, IP address, or OS." tip="Search matches the computer name, primary address, operating system, and enrollment status." bind:value={query} />
    {#if !offlineOnly}<Select id="dev-status-filter" label="Status" options={statusOptions} bind:value={statusFilter} tip="Online shows connected devices. Offline shows devices that have not checked in. Pending approval shows devices waiting for admin approval." />{/if}
    <span class="result-count">{filtered.length} {filtered.length === 1 ? 'device' : 'devices'}</span>
  </div>
  {#if loading && devices.length === 0}
    <div class="device-loading"><Skeleton lines={6} label="Loading devices" /></div>
  {:else if error && devices.length === 0}
    <EmptyState title="Could not load devices" detail={error}>{#snippet action()}<Button variant="secondary" onclick={() => void onRefresh()}>Try again</Button>{/snippet}</EmptyState>
  {:else}
    {#if error}<p class="glass-notice glass-notice--warning" role="status">{error} <Button variant="secondary" onclick={() => void onRefresh()}>Try again</Button></p>{/if}
    {#if filtered.length === 0}
      <EmptyState title={devices.length === 0 ? 'No enrolled devices yet' : 'No matching devices'} detail={devices.length === 0 ? 'Enroll your first computer in 3 steps: open Add devices, choose Windows or Linux, then prepare an installer. Copy the installer to the computer and run it as administrator. It appears on this page once it checks in with the Server.' : 'Try a different search term.'}>
        {#snippet action()}{#if devices.length === 0}<Button onclick={onAddDevices}>Add devices</Button>{/if}{/snippet}
      </EmptyState>
    {:else}
      <Table {columns} {rows} caption="Enrolled devices and protection status" onSort={sortBy}>
        {#snippet cell(row, key)}
          {@const device = deviceByID(String(row.id))}
          {#if key === 'hostname' && device}<button type="button" class="device-link" onclick={() => void onOpenDevice(device.id)}>{device.hostname}</button><div class="device-os">{device.os_name || 'Endpoint'} {device.os_version}</div>
          {:else if key === 'status' && device}<StatusPill tone={statusTone(device)}>{String(row.status)}</StatusPill>
          {:else if key === 'protection' && device}<StatusPill tone={protectionTone(device)}>{String(row.protection)}</StatusPill>
          {:else if key === 'modules' && device}<ModuleStatusStrip modules={device.modules} device={device} />
          {:else if key === 'primary_ip' && device}{#if devicePrimaryAddress(device)}<code>{devicePrimaryAddress(device)}</code>{:else}<span class="device-os">Pending sync</span>{/if}
          {:else if key === 'agent_version' && device}<span class="device-os">{row[key] ?? ''}</span>
          {:else if key === 'last_seen' && device}<time datetime={device.last_seen}>{row[key] ?? ''}</time>
          {:else}{row[key] ?? ''}{/if}
        {/snippet}
      </Table>
    {/if}
  {/if}
</Card>

<style>
  .eyebrow { margin: 0 0 var(--glass-space-1); color: var(--glass-text-muted); font-size: var(--glass-type-xs); font-weight: var(--glass-weight-semibold); letter-spacing: .06em; text-transform: uppercase; }
  .pending-section h2 { margin: 0; font-size: var(--glass-type-lg); }
  .pending-section p:not(.eyebrow) { color: var(--glass-text-secondary); }
  .pending-section {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-3);
    padding: var(--glass-space-4) var(--glass-space-5);
  }
  .pending-copy {
    color: var(--glass-text-secondary);
    margin-bottom: var(--glass-space-3);
  }
  .pending-list { margin-top: var(--glass-space-4); }
  .action-row { display: flex; flex-wrap: wrap; gap: var(--glass-space-2); }
  .device-toolbar { display: flex; align-items: flex-start; gap: var(--glass-space-4); margin-bottom: var(--glass-space-4); flex-wrap: wrap; }
  .device-toolbar > :first-child { width: min(420px, 100%); }
  .result-count { color: var(--glass-text-muted); font-size: var(--glass-type-sm); white-space: nowrap; padding-top: calc(var(--glass-space-4) + var(--glass-space-2)); }
  .device-loading { padding: var(--glass-space-3); }
  .glass-notice { padding: var(--glass-space-3) var(--glass-space-4); border-radius: var(--glass-radius-sm); font-size: var(--glass-type-sm); line-height: 1.5; }
  .glass-notice--success { background: var(--glass-status-protected-bg); border: 1px solid var(--glass-status-protected-border); color: var(--glass-status-protected); box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-protected-glow); }
  .glass-notice--warning { background: var(--glass-status-warning-bg); border: 1px solid var(--glass-status-warning-border); color: var(--glass-status-warning); box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-warning-glow); }
  .device-link { padding: 0; border: 0; background: none; color: var(--glass-status-info); font: inherit; font-weight: var(--glass-weight-semibold); text-align: left; cursor: pointer; }
  .device-os { margin-top: var(--glass-space-1); color: var(--glass-text-muted); font-size: var(--glass-type-xs); }
  @media (max-width: 640px) { .device-toolbar { align-items: stretch; flex-direction: column; } .result-count { padding: 0; } }
</style>
