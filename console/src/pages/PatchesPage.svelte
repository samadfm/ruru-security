<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { ruruApi, type ApiDevice, type ApiPatchesResponse, type ApiUpdateApproval, type ApiUpdateRing, type ApiMaintenanceWindow, type ApiDeviceUpdateStatus, type UpdateDecision, type ApiClientSite } from '../lib/api';
  import PageHeader from '../lib/ui/PageHeader.svelte';
  import Tabs from '../lib/ui/Tabs.svelte';
  import Button from '../lib/ui/Button.svelte';
  import Input from '../lib/ui/Input.svelte';
  import Select from '../lib/ui/Select.svelte';
  import Modal from '../lib/ui/Modal.svelte';
  import InfoTip from '../lib/ui/InfoTip.svelte';
  import Skeleton from '../lib/ui/Skeleton.svelte';
  import Badge from '../lib/ui/Badge.svelte';
  import Table from '../lib/ui/Table.svelte';

  interface Props {
    devices: ApiDevice[];
    clientId?: string;
    isMSP?: boolean;
    onOpenDevice?: (deviceId: string) => void;
  }

  let { devices, clientId = '', isMSP = false, onOpenDevice }: Props = $props();

  type TabName = 'missing' | 'approvals' | 'rings' | 'windows' | 'status';
  let activeTab = $state<TabName>('missing');

  let scope = $state<'client' | 'fleet'>('client');
  let loading = $state(false);
  let loadError = $state('');
  let report = $state<ApiPatchesResponse | null>(null);
  let severityFilter = $state<'All' | 'Critical' | 'Important' | 'Moderate' | 'Low'>('All');
  let searchQuery = $state('');

  // Approvals
  let approvalsLoading = $state(false);
  let approvalsError = $state('');
  let approvals = $state<ApiUpdateApproval[]>([]);
  let showApprovalModal = $state(false);
  let editingApproval = $state<ApiUpdateApproval | null>(null);
  let approvalForm = $state({ kb: '', title: '', severity: 'Unspecified', decision: 'pending' as UpdateDecision });

  // Rings
  let ringsLoading = $state(false);
  let ringsError = $state('');
  let rings = $state<ApiUpdateRing[]>([]);
  let showRingModal = $state(false);
  let editingRing = $state<ApiUpdateRing | null>(null);
  let ringForm = $state({ name: '', description: '', order_index: 0, order_index_str: '0', site_id: '', tags: '' as string, device_ids: '' as string });

  // Maintenance Windows
  let windowsLoading = $state(false);
  let windowsError = $state('');
  let windows = $state<ApiMaintenanceWindow[]>([]);
  let showWindowModal = $state(false);
  let editingWindow = $state<ApiMaintenanceWindow | null>(null);
  let windowForm = $state({
    name: '',
    description: '',
    schedule_type: 'weekly' as 'weekly' | 'cron',
    weekly_days: [] as number[],
    window_start_utc: '02:00',
    window_end_utc: '06:00',
    cron_expression: '',
    reboot_policy: 'if_required' as 'never' | 'if_required' | 'always',
    reboot_notice_minutes: 15,
    reboot_notice_minutes_str: '15',
    reboot_force_after_minutes: 120,
    reboot_force_after_minutes_str: '120',
    deadline_days: 0,
    deadline_days_str: '0',
    ring_id: '',
    enabled: true,
  });

  // Device Update Status
  let statusLoading = $state(false);
  let statusError = $state('');
  let deviceStatuses = $state<ApiDeviceUpdateStatus[]>([]);
  let statusFilter = $state({ device_id: '', kb: '', status: '', ring_id: '' });

  const uniqueSites = $state<ApiClientSite[]>([]);

  async function loadPatches(): Promise<void> {
    loading = true;
    loadError = '';
    try {
      if (scope === 'fleet' && isMSP) {
        report = await ruruApi.getFleetPatches();
      } else if (clientId) {
        report = await ruruApi.getClientPatches(clientId);
      } else {
        report = await ruruApi.getFleetPatches();
      }
    } catch (err) {
      loadError = err instanceof Error ? err.message : 'Unable to load patch status.';
    } finally {
      loading = false;
    }
  }

  async function loadApprovals(): Promise<void> {
    if (!clientId) return;
    approvalsLoading = true;
    approvalsError = '';
    try {
      const res = await ruruApi.listUpdateApprovals(clientId);
      approvals = res.approvals;
    } catch (err) {
      approvalsError = err instanceof Error ? err.message : 'Failed to load approvals.';
    } finally {
      approvalsLoading = false;
    }
  }

  async function loadRings(): Promise<void> {
    if (!clientId) return;
    ringsLoading = true;
    ringsError = '';
    try {
      const res = await ruruApi.listUpdateRings(clientId);
      rings = res.rings;
    } catch (err) {
      ringsError = err instanceof Error ? err.message : 'Failed to load rings.';
    } finally {
      ringsLoading = false;
    }
  }

  async function loadWindows(): Promise<void> {
    if (!clientId) return;
    windowsLoading = true;
    windowsError = '';
    try {
      const res = await ruruApi.listMaintenanceWindows(clientId);
      windows = res.windows;
    } catch (err) {
      windowsError = err instanceof Error ? err.message : 'Failed to load maintenance windows.';
    } finally {
      windowsLoading = false;
    }
  }

  async function loadDeviceStatus(): Promise<void> {
    if (!clientId) return;
    statusLoading = true;
    statusError = '';
    try {
      const res = await ruruApi.listDeviceUpdateStatus(clientId, statusFilter);
      deviceStatuses = res.statuses;
    } catch (err) {
      statusError = err instanceof Error ? err.message : 'Failed to load device update status.';
    } finally {
      statusLoading = false;
    }
  }

  async function loadSites(): Promise<void> {
    if (!clientId) return;
    try {
      const res = await ruruApi.listClientSites(clientId);
      uniqueSites.splice(0, uniqueSites.length, ...res.sites);
    } catch (err) {
      console.error('Failed to load sites:', err);
    }
  }

  $effect(() => {
    void scope;
    void clientId;
    void isMSP;
    void loadPatches();
    void loadSites();
  });

  $effect(() => {
    if (activeTab === 'approvals' && clientId) loadApprovals();
    else if (activeTab === 'rings' && clientId) { loadRings(); loadSites(); }
    else if (activeTab === 'windows' && clientId) { loadWindows(); loadRings(); }
    else if (activeTab === 'status' && clientId) loadDeviceStatus();
  });

  const filteredItems = $derived.by(() => {
    const items = report?.items ?? [];
    const q = searchQuery.trim().toLowerCase();
    return items.filter((item) => {
      if (severityFilter !== 'All' && item.severity !== severityFilter) {
        return false;
      }
      if (!q) return true;
      return (
        item.hostname.toLowerCase().includes(q) ||
        item.client_name.toLowerCase().includes(q) ||
        item.kb.toLowerCase().includes(q) ||
        item.title.toLowerCase().includes(q)
      );
    });
  });

  const filteredApprovals = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    return approvals.filter((a) => {
      if (!q) return true;
      return (
        a.kb.toLowerCase().includes(q) ||
        a.title.toLowerCase().includes(q)
      );
    });
  });

  const filteredStatuses = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    return deviceStatuses.filter((s) => {
      if (!q) return true;
      return (
        s.device_hostname?.toLowerCase().includes(q) ||
        s.kb.toLowerCase().includes(q) ||
        s.title.toLowerCase().includes(q)
      );
    });
  });

  const devicesWithCountsOnly = $derived(
    devices.filter((d) => d.pending_updates > 0)
  );

  function tabChange(tabId: string): void {
    activeTab = tabId as TabName;
  }

  const tabList = $derived([
    { id: 'missing', label: 'Missing Updates' },
    { id: 'approvals', label: 'Approvals', disabled: !clientId },
    { id: 'rings', label: 'Rings', disabled: !clientId },
    { id: 'windows', label: 'Maintenance Windows', disabled: !clientId },
    { id: 'status', label: 'Device Status', disabled: !clientId },
  ]);

  // Approval actions
  function openApprovalModal(approval?: ApiUpdateApproval): void {
    if (approval) {
      editingApproval = approval;
      approvalForm = { kb: approval.kb, title: approval.title, severity: approval.severity, decision: approval.decision };
    } else {
      editingApproval = null;
      approvalForm = { kb: '', title: '', severity: 'Unspecified', decision: 'pending' };
    }
    showApprovalModal = true;
  }

  function closeApprovalModal(): void {
    showApprovalModal = false;
    editingApproval = null;
  }

  async function saveApproval(): Promise<void> {
    if (!clientId || !approvalForm.kb.trim()) return;
    try {
      await ruruApi.setUpdateApproval(clientId, approvalForm);
      await loadApprovals();
      closeApprovalModal();
    } catch (err) {
      console.error('Failed to save approval:', err);
    }
  }

  // Ring actions
  function openRingModal(ring?: ApiUpdateRing): void {
    if (ring) {
      editingRing = ring;
      ringForm = { name: ring.name, description: ring.description, order_index: ring.order_index, order_index_str: String(ring.order_index), site_id: ring.site_id || '', tags: ring.tags.join(', '), device_ids: ring.device_ids.join(', ') };
    } else {
      editingRing = null;
      ringForm = { name: '', description: '', order_index: 0, order_index_str: '0', site_id: '', tags: '', device_ids: '' };
    }
    showRingModal = true;
  }

  function closeRingModal(): void {
    showRingModal = false;
    editingRing = null;
  }

  async function saveRing(): Promise<void> {
    if (!clientId || !ringForm.name.trim()) return;
    try {
      const payload = {
        ...ringForm,
        order_index: parseInt(ringForm.order_index_str, 10) || 0,
        tags: ringForm.tags ? ringForm.tags.split(',').map(t => t.trim()).filter(Boolean) : [],
        device_ids: ringForm.device_ids ? ringForm.device_ids.split(',').map(d => d.trim()).filter(Boolean) : [],
      };
      if (editingRing) {
        await ruruApi.updateUpdateRing(clientId, editingRing.id, payload);
      } else {
        await ruruApi.createUpdateRing(clientId, payload);
      }
      await loadRings();
      closeRingModal();
    } catch (err) {
      console.error('Failed to save ring:', err);
    }
  }

  async function deleteRing(ring: ApiUpdateRing): Promise<void> {
    if (!clientId || !confirm(`Delete ring "${ring.name}"?`)) return;
    try {
      await ruruApi.deleteUpdateRing(clientId, ring.id);
      await loadRings();
    } catch (err) {
      console.error('Failed to delete ring:', err);
    }
  }

  // Maintenance Window actions
  function openWindowModal(window?: ApiMaintenanceWindow): void {
    if (window) {
      editingWindow = window;
      windowForm = {
        name: window.name,
        description: window.description,
        schedule_type: window.schedule_type,
        weekly_days: window.weekly_days,
        window_start_utc: window.window_start_utc,
        window_end_utc: window.window_end_utc,
        cron_expression: window.cron_expression || '',
        reboot_policy: window.reboot_policy,
        reboot_notice_minutes: window.reboot_notice_minutes,
        reboot_notice_minutes_str: String(window.reboot_notice_minutes),
        reboot_force_after_minutes: window.reboot_force_after_minutes,
        reboot_force_after_minutes_str: String(window.reboot_force_after_minutes),
        deadline_days: window.deadline_days,
        deadline_days_str: String(window.deadline_days),
        ring_id: window.ring_id || '',
        enabled: window.enabled,
      };
    } else {
      editingWindow = null;
      windowForm = {
        name: '',
        description: '',
        schedule_type: 'weekly',
        weekly_days: [],
        window_start_utc: '02:00',
        window_end_utc: '06:00',
        cron_expression: '',
        reboot_policy: 'if_required',
        reboot_notice_minutes: 15,
        reboot_notice_minutes_str: '15',
        reboot_force_after_minutes: 120,
        reboot_force_after_minutes_str: '120',
        deadline_days: 0,
        deadline_days_str: '0',
        ring_id: '',
        enabled: true,
      };
    }
    showWindowModal = true;
  }

  function closeWindowModal(): void {
    showWindowModal = false;
    editingWindow = null;
  }

  async function saveWindow(): Promise<void> {
    if (!clientId || !windowForm.name.trim()) return;
    try {
      const payload = {
        ...windowForm,
        reboot_notice_minutes: parseInt(windowForm.reboot_notice_minutes_str, 10) || 0,
        reboot_force_after_minutes: parseInt(windowForm.reboot_force_after_minutes_str, 10) || 0,
        deadline_days: parseInt(windowForm.deadline_days_str, 10) || 0,
      };
      if (editingWindow) {
        await ruruApi.updateMaintenanceWindow(clientId, editingWindow.id, payload);
      } else {
        await ruruApi.createMaintenanceWindow(clientId, payload);
      }
      await loadWindows();
      closeWindowModal();
    } catch (err) {
      console.error('Failed to save maintenance window:', err);
    }
  }

  async function deleteWindow(window: ApiMaintenanceWindow): Promise<void> {
    if (!clientId || !confirm(`Delete maintenance window "${window.name}"?`)) return;
    try {
      await ruruApi.deleteMaintenanceWindow(clientId, window.id);
      await loadWindows();
    } catch (err) {
      console.error('Failed to delete maintenance window:', err);
    }
  }

  // Device Status actions
  async function recalculateRings(): Promise<void> {
    if (!clientId || !confirm('Recalculate ring assignments for all devices? This will update device ring membership based on current ring criteria.')) return;
    try {
      await ruruApi.recalculateRingAssignments(clientId);
      await loadDeviceStatus();
    } catch (err) {
      console.error('Failed to recalculate ring assignments:', err);
    }
  }

  function severityBadgeClass(sev: string): string {
    if (sev === 'Critical') return 'danger';
    if (sev === 'Important') return 'warning';
    if (sev === 'Moderate') return 'info';
    if (sev === 'Low') return 'protected';
    return 'info';
  }

  function decisionBadgeClass(dec: string): string {
    if (dec === 'approved') return 'protected';
    if (dec === 'declined') return 'danger';
    return 'warning';
  }

  function statusBadgeClass(st: string): string {
    if (st === 'installed') return 'protected';
    if (st === 'failed') return 'danger';
    if (st === 'installing' || st === 'downloading' || st === 'rebooting') return 'info';
    if (st === 'reboot_pending') return 'warning';
    if (st === 'scheduled') return 'info';
    return 'info';
  }

  function rebootPolicyBadgeClass(policy: string): string {
    if (policy === 'never') return 'protected';
    if (policy === 'always') return 'danger';
    return 'warning';
  }
</script>

<PageHeader title="Patch Management" detail="View missing updates, approve or decline updates per client, configure rings for staged rollout, set maintenance windows, and track installation status." />

{#if loadError}
  <div class="glass-notice glass-notice--danger" role="alert">
    {loadError} <Button variant="secondary" size="sm" onclick={() => void loadPatches()}>Try again</Button>
  </div>
{/if}

<Tabs tabs={tabList} active={activeTab} onchange={tabChange} />

<!-- Missing Updates Tab (Original) -->
{#if activeTab === 'missing'}
  <div class="tab-content">
    <div class="row-between">
      <div class="row-actions">
        {#if isMSP}
          <Button variant={scope === 'client' ? 'primary' : 'secondary'} onclick={() => (scope = 'client')}>
            Current Client
          </Button>
          <Button variant={scope === 'fleet' ? 'primary' : 'secondary'} onclick={() => (scope = 'fleet')}>
            All Clients (Fleet)
          </Button>
        {/if}
        <Button variant="secondary" disabled={loading} onclick={() => void loadPatches()}>
          {loading ? 'Refreshing...' : 'Refresh'}
        </Button>
      </div>
    </div>

    {#if report}
      <div class="kpi-grid">
        <div class="kpi-card">
          <span class="kpi-label">Missing updates</span>
          <strong class="kpi-value">{report.totals.pending_updates_total}</strong>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">Critical</span>
          <strong class="kpi-value">{report.totals.critical_count}</strong>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">Important</span>
          <strong class="kpi-value">{report.totals.important_count}</strong>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">Devices needing patches</span>
          <strong class="kpi-value">
            {report.totals.devices_needing_patches} / {report.totals.devices_total}
          </strong>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">Oldest pending update</span>
          <strong class="kpi-value">{report.totals.oldest_age_days} d</strong>
        </div>
      </div>

      {#if scope === 'fleet' && report.clients.length > 0}
        <h3>Client Totals</h3>
        <Table
          columns={[
            { key: 'client', label: 'Client' },
            { key: 'devices', label: 'Devices' },
            { key: 'needing', label: 'Needing patches' },
            { key: 'missing', label: 'Missing updates' },
            { key: 'critical', label: 'Critical' },
            { key: 'important', label: 'Important' },
            { key: 'oldest', label: 'Oldest age' },
          ]}
          rows={report.clients.map((c) => ({
            id: c.client_id,
            client: c.client_name,
            devices: c.devices_total,
            needing: c.devices_needing_patches,
            missing: c.pending_updates_total,
            critical: c.critical_count,
            important: c.important_count,
            oldest: `${c.oldest_age_days} d`,
          }))}
          caption="Client totals for devices, missing updates, critical and important counts, and oldest age"
        >
          {#snippet cell(row, col)}
            {#if col === 'critical'}
              <Badge tone={Number(row.critical) > 0 ? 'danger' : 'protected'}>{row.critical}</Badge>
            {:else}
              {row[col] ?? ''}
            {/if}
          {/snippet}
        </Table>
      {/if}

      <div class="filter-row">
        <Input id="patch-search" label="Search" type="search" placeholder="Filter by device, client, KB, or title..." bind:value={searchQuery} />
        <div class="row-actions">
          {#each ['All', 'Critical', 'Important', 'Moderate', 'Low'] as sev (sev)}
            <Button
              variant={severityFilter === sev ? 'primary' : 'secondary'}
              onclick={() => (severityFilter = sev as 'All' | 'Critical' | 'Important' | 'Moderate' | 'Low')}
            >
              {sev}
            </Button>
          {/each}
        </div>
      </div>

      {#if report.totals.devices_total === 0}
        <div class="glass-notice">
          No devices are enrolled yet. Add a Windows endpoint to track missing security updates.
        </div>
      {:else if report.totals.pending_updates_total === 0}
        <div class="glass-notice glass-notice--ok" role="status">
          <strong>All caught up:</strong> 0 missing Windows updates reported across
          {report.totals.devices_total} device(s). Agents refresh Windows Update metadata every 15 minutes.
        </div>
      {:else if filteredItems.length === 0 && devicesWithCountsOnly.length > 0 && report.items.length === 0}
        <div class="glass-notice">
          {report.totals.pending_updates_total} pending update(s) reported by older agent builds without
          per-KB breakdown. Upgrade agents to see KB, title, severity, and age per update.
        </div>
      {:else if filteredItems.length === 0}
        <div class="glass-notice">No missing updates match the current filter.</div>
      {:else}
        <Table
          columns={[
            { key: 'device', label: 'Device' },
            ...(scope === 'fleet' ? [{ key: 'client', label: 'Client' }] : []),
            { key: 'kb', label: 'KB' },
            { key: 'title', label: 'Title' },
            { key: 'severity', label: 'Severity' },
            { key: 'age', label: 'Age' },
          ]}
          rows={filteredItems.map((item) => ({
            id: `${item.device_id}-${item.kb}-${item.title}`,
            device: item.hostname,
            client: item.client_name,
            kb: item.kb || 'N/A',
            title: item.title,
            severity: item.severity,
            severityTone: severityBadgeClass(item.severity) as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good',
            age: `${item.age_days} d`,
            canOpen: Boolean(onOpenDevice && item.client_id === clientId),
            deviceId: item.device_id,
          }))}
          caption="Missing updates with device, client, KB, title, severity, and age"
        >
          {#snippet cell(row, col)}
            {#if col === 'device'}
              {#if row.canOpen}
                <Button variant="ghost" size="sm" onclick={() => onOpenDevice?.(row.deviceId as string)}>
                  {row.device}
                </Button>
              {:else}
                {row.device}
              {/if}
            {:else if col === 'severity'}
              <Badge tone={row.severityTone as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good'}>{row.severity}</Badge>
            {:else}
              {row[col] ?? ''}
            {/if}
          {/snippet}
        </Table>
      {/if}
    {/if}
  </div>
{/if}

<!-- Approvals Tab -->
{#if activeTab === 'approvals' && clientId}
  <div class="tab-content">
    <div class="row-between">
      <h3>Update Approvals</h3>
      <Button variant="primary" onclick={() => openApprovalModal()}>
        Add Approval
      </Button>
    </div>

    {#if approvalsLoading}
      <div class="skeleton-table">
        {#each Array(5) as _item, i (i)}
          <Skeleton lines={1} label="Loading" />
        {/each}
      </div>
    {:else if approvalsError}
      <div class="glass-notice glass-notice--danger" role="alert">
        {approvalsError} <Button variant="secondary" onclick={() => void loadApprovals()}>Try again</Button>
      </div>
    {:else if filteredApprovals.length === 0}
      <div class="glass-notice">
        No approvals configured. Add an approval to approve or decline a specific KB for this client.
      </div>
    {:else}
      <Table
        columns={[
          { key: 'kb', label: 'KB' },
          { key: 'title', label: 'Title' },
          { key: 'severity', label: 'Severity' },
          { key: 'decision', label: 'Decision' },
          { key: 'decidedBy', label: 'Decided By' },
          { key: 'decidedAt', label: 'Decided At' },
          { key: 'actions', label: '' },
        ]}
        rows={filteredApprovals.map((a) => ({
          id: a.id,
          kb: a.kb,
          title: a.title || '—',
          severity: a.severity,
          decision: a.decision,
          decisionTone: decisionBadgeClass(a.decision),
          decidedBy: a.decided_by || '—',
          decidedAt: a.decided_at ? new Date(a.decided_at).toLocaleString() : '—',
        }))}
        caption="Update approvals with KB, title, severity, decision, decided by, decided at, and actions"
      >
        {#snippet cell(row, col)}
          {#if col === 'kb'}
            <code>{row.kb}</code>
          {:else if col === 'decision'}
            <Badge tone={row.decisionTone as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good'}>{row.decision}</Badge>
          {:else if col === 'actions'}
            <Button variant="secondary" size="sm" onclick={() => openApprovalModal(filteredApprovals.find((a) => a.id === row.id)!)}>Edit</Button>
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
    {/if}
  </div>
{/if}

<!-- Rings Tab -->
{#if activeTab === 'rings' && clientId}
  <div class="tab-content">
    <div class="row-between">
      <h3>Update Rings</h3>
      <Button variant="primary" onclick={() => openRingModal()}>
        Create Ring
      </Button>
    </div>
    <p class="muted" style="margin-bottom: var(--glass-space-4);">
      Rings define staged rollout order. Devices are assigned to the first matching ring based on site, tags, or explicit device list.
      Lower order index runs first (test devices first).
    </p>

    {#if ringsLoading}
      <div class="skeleton-table">
        {#each Array(5) as _item, i (i)}
          <Skeleton lines={1} label="Loading" />
        {/each}
      </div>
    {:else if ringsError}
      <div class="glass-notice glass-notice--danger" role="alert">
        {ringsError} <Button variant="secondary" onclick={() => void loadRings()}>Try again</Button>
      </div>
    {:else if rings.length === 0}
      <div class="glass-notice">
        No rings configured. Create a ring to start staged rollout.
      </div>
    {:else}
      <Table
        columns={[
          { key: 'order', label: 'Order' },
          { key: 'name', label: 'Name' },
          { key: 'description', label: 'Description' },
          { key: 'site', label: 'Site' },
          { key: 'tags', label: 'Tags' },
          { key: 'devices', label: 'Explicit Devices' },
          { key: 'actions', label: '' },
        ]}
        rows={rings.map((r) => ({
          id: r.id,
          order: r.order_index,
          name: r.name,
          description: r.description || '—',
          site: uniqueSites.find((s) => s.id === r.site_id)?.name || '—',
          tags: r.tags.join(', ') || '—',
          devices: r.device_ids.length > 0 ? `${r.device_ids.length} device(s)` : '—',
        }))}
        caption="Update rings with order, name, description, site, tags, explicit devices, and actions"
      >
        {#snippet cell(row, col)}
          {#if col === 'actions'}
            <div class="row-actions">
              <Button variant="secondary" size="sm" onclick={() => openRingModal(rings.find((r) => r.id === row.id)!)}>Edit</Button>
              <Button variant="danger" size="sm" onclick={() => deleteRing(rings.find((r) => r.id === row.id)!)}>Delete</Button>
            </div>
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
    {/if}
  </div>
{/if}

<!-- Maintenance Windows Tab -->
{#if activeTab === 'windows' && clientId}
  <div class="tab-content">
    <div class="row-between">
      <h3>Maintenance Windows</h3>
      <Button variant="primary" onclick={() => openWindowModal()}>
        Create Window
      </Button>
    </div>
    <p class="muted" style="margin-bottom: var(--glass-space-4);">
      Maintenance windows define when approved updates may be installed and reboot behavior.
    </p>

    {#if windowsLoading}
      <div class="skeleton-table">
        {#each Array(5) as _item, i (i)}
          <Skeleton lines={1} label="Loading" />
        {/each}
      </div>
    {:else if windowsError}
      <div class="glass-notice glass-notice--danger" role="alert">
        {windowsError} <Button variant="secondary" onclick={() => void loadWindows()}>Try again</Button>
      </div>
    {:else if windows.length === 0}
      <div class="glass-notice">
        No maintenance windows configured. Create a window to schedule update installation.
      </div>
    {:else}
      <Table
        columns={[
          { key: 'name', label: 'Name' },
          { key: 'schedule', label: 'Schedule' },
          { key: 'window', label: 'Window (UTC)' },
          { key: 'reboot', label: 'Reboot Policy' },
          { key: 'notice', label: 'Notice' },
          { key: 'force', label: 'Force After' },
          { key: 'deadline', label: 'Deadline' },
          { key: 'ring', label: 'Ring' },
          { key: 'enabled', label: 'Enabled' },
          { key: 'actions', label: '' },
        ]}
        rows={windows.map((w) => ({
          id: w.id,
          name: w.name,
          schedule: w.schedule_type === 'weekly'
            ? (w.weekly_days.length > 0
                ? w.weekly_days.map((d) => ['Sun','Mon','Tue','Wed','Thu','Fri','Sat'][d]).join(', ')
                : 'Daily')
            : 'Cron: ' + (w.cron_expression || '—'),
          window: `${w.window_start_utc} – ${w.window_end_utc}`,
          reboot: w.reboot_policy,
          rebootTone: rebootPolicyBadgeClass(w.reboot_policy),
          notice: `${w.reboot_notice_minutes} min`,
          force: `${w.reboot_force_after_minutes} min`,
          deadline: w.deadline_days > 0 ? `${w.deadline_days} days` : 'None',
          ring: rings.find((r) => r.id === w.ring_id)?.name || 'All',
          enabled: w.enabled ? 'Yes' : 'No',
          enabledTone: w.enabled ? 'protected' : 'info',
        }))}
        caption="Maintenance windows with name, schedule, window, reboot policy, notice, force after, deadline, ring, enabled, and actions"
      >
        {#snippet cell(row, col)}
          {#if col === 'reboot'}
            <Badge tone={row.rebootTone as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good'}>{row.reboot}</Badge>
          {:else if col === 'enabled'}
            <Badge tone={row.enabledTone as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good'}>{row.enabled}</Badge>
          {:else if col === 'actions'}
            <div class="row-actions">
              <Button variant="secondary" size="sm" onclick={() => openWindowModal(windows.find((w) => w.id === row.id)!)}>Edit</Button>
              <Button variant="danger" size="sm" onclick={() => deleteWindow(windows.find((w) => w.id === row.id)!)}>Delete</Button>
            </div>
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
    {/if}
  </div>
{/if}

<!-- Device Status Tab -->
{#if activeTab === 'status' && clientId}
  <div class="tab-content">
    <div class="row-between">
      <h3>Device Update Status</h3>
      <div class="row-actions">
        <Button variant="secondary" onclick={() => recalculateRings()}>
          Recalculate Ring Assignments
        </Button>
        <Button variant="secondary" disabled={statusLoading} onclick={() => loadDeviceStatus()}>
          {statusLoading ? 'Refreshing...' : 'Refresh'}
        </Button>
      </div>
    </div>

    <div class="filter-row">
      <Input id="status-search" label="Search" type="search" placeholder="Filter by device, KB, status, or ring..." bind:value={searchQuery} />
      <Select id="status-filter" label="Status" bind:value={statusFilter.status} options={[
        { value: '', label: 'All Statuses' },
        { value: 'pending_approval', label: 'Pending Approval' },
        { value: 'approved', label: 'Approved' },
        { value: 'declined', label: 'Declined' },
        { value: 'scheduled', label: 'Scheduled' },
        { value: 'downloading', label: 'Downloading' },
        { value: 'installing', label: 'Installing' },
        { value: 'installed', label: 'Installed' },
        { value: 'failed', label: 'Failed' },
        { value: 'reboot_pending', label: 'Reboot Pending' },
        { value: 'rebooting', label: 'Rebooting' },
      ]} />
    </div>

    {#if statusLoading}
      <div class="skeleton-table">
        {#each Array(5) as _item, i (i)}
          <Skeleton lines={1} label="Loading" />
        {/each}
      </div>
    {:else if statusError}
      <div class="glass-notice glass-notice--danger" role="alert">
        {statusError} <Button variant="secondary" onclick={() => void loadDeviceStatus()}>Try again</Button>
      </div>
    {:else if filteredStatuses.length === 0}
      <div class="glass-notice">No device update status records match the current filter.</div>
    {:else}
      <Table
        columns={[
          { key: 'device', label: 'Device' },
          { key: 'kb', label: 'KB' },
          { key: 'title', label: 'Title' },
          { key: 'status', label: 'Status', nowrap: true },
          { key: 'ring', label: 'Ring' },
          { key: 'window', label: 'Window' },
          { key: 'scheduled', label: 'Scheduled', nowrap: true },
          { key: 'completed', label: 'Completed', nowrap: true },
          { key: 'result', label: 'Error / Result' },
        ]}
        rows={filteredStatuses.map((s) => ({
          id: s.id,
          device: s.device_hostname || s.device_id,
          kb: s.kb,
          title: s.title || '—',
          status: s.status,
          statusTone: statusBadgeClass(s.status),
          ring: rings.find((r) => r.id === s.ring_id)?.name || '—',
          window: windows.find((w) => w.id === s.window_id)?.name || '—',
          scheduled: s.scheduled_at ? new Date(s.scheduled_at).toLocaleString() : '—',
          completed: s.completed_at ? new Date(s.completed_at).toLocaleString() : '—',
          result: s.error_detail || s.result_detail || '—',
        }))}
        caption="Device update status with device, KB, title, status, ring, window, scheduled, completed, and result"
      >
        {#snippet cell(row, col)}
          {#if col === 'kb'}
            <code>{row.kb}</code>
          {:else if col === 'status'}
            <Badge tone={row.statusTone as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good'}>{row.status}</Badge>
          {:else if col === 'result'}
            <span class="result-text" style="max-width: 300px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; display: block;">{row.result}</span>
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
    {/if}
  </div>
{/if}

<!-- Approval Modal -->
{#if showApprovalModal}
  <Modal open={showApprovalModal} title={editingApproval ? 'Edit Approval' : 'Add Approval'} onclose={closeApprovalModal}>
    <form onsubmit={async (e) => { e.preventDefault(); await saveApproval(); }} class="glass-form">
      <div class="form-grid">
        <div class="form-field">
          <Input id="approval-kb" label="KB Number" bind:value={approvalForm.kb} placeholder="KB5048685" required maxlength={32} />
          <InfoTip text="The Windows Update KB article number (e.g., KB5048685)." />
        </div>
        <div class="form-field">
          <Input id="approval-title" label="Title" bind:value={approvalForm.title} placeholder="2026-12 Cumulative Security Update" maxlength={256} />
        </div>
        <div class="form-field">
          <Select id="approval-severity" label="Severity" bind:value={approvalForm.severity} options={[
            { value: 'Critical', label: 'Critical' },
            { value: 'Important', label: 'Important' },
            { value: 'Moderate', label: 'Moderate' },
            { value: 'Low', label: 'Low' },
            { value: 'Unspecified', label: 'Unspecified' },
          ]} />
        </div>
        <div class="form-field">
          <Select id="approval-decision" label="Decision" bind:value={approvalForm.decision} options={[
            { value: 'pending', label: 'Pending' },
            { value: 'approved', label: 'Approved' },
            { value: 'declined', label: 'Declined' },
          ]} />
          <InfoTip text="Approved updates will be installed according to the client's rings and maintenance windows. Declined updates will never be installed." />
        </div>
      </div>
      <div class="modal-actions">
        <Button variant="secondary" type="button" onclick={closeApprovalModal}>
          Cancel
        </Button>
        <Button variant="primary" type="submit">
          Save
        </Button>
      </div>
    </form>
  </Modal>
{/if}

<!-- Ring Modal -->
{#if showRingModal}
  <Modal open={showRingModal} title={editingRing ? 'Edit Ring' : 'Create Ring'} onclose={closeRingModal}>
    <form onsubmit={async (e) => { e.preventDefault(); await saveRing(); }} class="glass-form">
      <div class="form-grid">
        <div class="form-field">
          <Input id="ring-name" label="Name" bind:value={ringForm.name} placeholder="Test Devices" required maxlength={64} />
        </div>
        <div class="form-field">
          <Input id="ring-description" label="Description" bind:value={ringForm.description} placeholder="Initial test devices before broad rollout" maxlength={512} />
        </div>
        <div class="form-field">
          <Input id="ring-order" label="Order Index" type="number" bind:value={ringForm.order_index_str} />
          <InfoTip text="Lower numbers run first. Ring 0 = test devices, Ring 1 = early adopters, etc." />
        </div>
        <div class="form-field">
          <Select id="ring-site" label="Site (optional)" bind:value={ringForm.site_id} options={[{ value: '', label: 'All sites' }, ...uniqueSites.map((s) => ({ value: s.id, label: s.name }))]} />
        </div>
        <div class="form-field">
          <Input id="ring-tags" label="Tags (optional, comma-separated)" bind:value={ringForm.tags} placeholder="test, canary" maxlength={512} />
          <InfoTip text="Devices matching ALL specified tags will be included in this ring." />
        </div>
        <div class="form-field">
          <Input id="ring-devices" label="Explicit Device IDs (optional, comma-separated)" bind:value={ringForm.device_ids} placeholder="device-uuid-1, device-uuid-2" maxlength={512} />
          <InfoTip text="Explicitly include these devices in this ring regardless of site or tags." />
        </div>
      </div>
      <div class="modal-actions">
        <Button variant="secondary" type="button" onclick={closeRingModal}>
          Cancel
        </Button>
        <Button variant="primary" type="submit">
          Save
        </Button>
      </div>
    </form>
  </Modal>
{/if}

<!-- Maintenance Window Modal -->
{#if showWindowModal}
  <Modal open={showWindowModal} title={editingWindow ? 'Edit Maintenance Window' : 'Create Maintenance Window'} onclose={closeWindowModal}>
    <form onsubmit={async (e) => { e.preventDefault(); await saveWindow(); }} class="glass-form">
      <div class="form-grid">
        <div class="form-field">
          <Input id="window-name" label="Name" bind:value={windowForm.name} placeholder="Weekly Maintenance" required maxlength={64} />
        </div>
        <div class="form-field">
          <Select id="window-schedule-type" label="Schedule Type" bind:value={windowForm.schedule_type} options={[
            { value: 'weekly', label: 'Weekly' },
            { value: 'cron', label: 'Cron Expression' },
          ]} />
        </div>
      </div>

      {#if windowForm.schedule_type === 'weekly'}
        <fieldset class="form-field">
          <legend>Days of Week (0=Sun .. 6=Sat)</legend>
          <div class="checkbox-group">
            {#each [0,1,2,3,4,5,6] as day (day)}
              <label class="checkbox-label">
                <input type="checkbox" checked={windowForm.weekly_days.includes(day)} onchange={(e: Event) => {
                  const target = e.target as HTMLInputElement;
                  if (target.checked) windowForm.weekly_days = [...windowForm.weekly_days, day];
                  else windowForm.weekly_days = windowForm.weekly_days.filter((d) => d !== day);
                }} />
                <span>{['Sun','Mon','Tue','Wed','Thu','Fri','Sat'][day]}</span>
              </label>
            {/each}
          </div>
        </fieldset>
        <div class="form-grid">
          <div class="form-field">
            <Input id="window-start" label="Window Start (UTC)" type="time" bind:value={windowForm.window_start_utc} />
          </div>
          <div class="form-field">
            <Input id="window-end" label="Window End (UTC)" type="time" bind:value={windowForm.window_end_utc} />
          </div>
        </div>
      {:else}
        <div class="form-field">
          <Input id="window-cron" label="Cron Expression (UTC)" bind:value={windowForm.cron_expression} placeholder="0 2 * * 1" maxlength={128} />
          <InfoTip text="Standard cron expression in UTC. Example: '0 2 * * 1' = 02:00 every Monday." />
        </div>
      {/if}

      <div class="form-field">
        <Select id="window-reboot-policy" label="Reboot Policy" bind:value={windowForm.reboot_policy} options={[
          { value: 'never', label: 'Never reboot' },
          { value: 'if_required', label: 'Reboot if required by update' },
          { value: 'always', label: 'Always reboot after installation' },
        ]} />
        <InfoTip text="Controls whether the device reboots after installing updates in this window." />
      </div>

      <div class="form-grid">
        <div class="form-field">
          <Input id="window-notice" label="User Notice Before Reboot (minutes)" type="number" bind:value={windowForm.reboot_notice_minutes_str} min={0} max={1440} />
        </div>
        <div class="form-field">
          <Input id="window-force" label="Force Reboot After (minutes)" type="number" bind:value={windowForm.reboot_force_after_minutes_str} min={0} max={10080} />
          <InfoTip text="Force reboot even if user defers. 0 = never force." />
        </div>
      </div>

      <div class="form-field">
        <Input id="window-deadline" label="Installation Deadline (days after approval)" type="number" bind:value={windowForm.deadline_days_str} min={0} max={365} />
        <InfoTip text="Updates must be installed within this many days of approval. 0 = no deadline." />
      </div>

      <div class="form-field">
        <Select id="window-ring" label="Ring (optional)" bind:value={windowForm.ring_id} options={[{ value: '', label: 'All rings' }, ...rings.map((r) => ({ value: r.id, label: r.name }))]} />
      </div>

      <div class="form-grid">
        <div class="form-field">
          <Input id="window-description" label="Description" bind:value={windowForm.description} placeholder="Standard weekly maintenance window" maxlength={512} />
        </div>
        <div class="form-field checkbox-field">
          <label class="checkbox-label">
            <input type="checkbox" bind:checked={windowForm.enabled} id="window-enabled" />
            <span>Enabled</span>
          </label>
        </div>
      </div>

      <div class="modal-actions">
        <Button variant="secondary" type="button" onclick={closeWindowModal}>
          Cancel
        </Button>
        <Button variant="primary" type="submit">
          Save
        </Button>
      </div>
    </form>
  </Modal>
{/if}

<style>
  .tab-content { margin-top: var(--glass-space-5); }
  .form-grid { display: grid; grid-template-columns: 1fr 1fr; gap: var(--glass-space-4); }
  .form-field { margin-bottom: var(--glass-space-3); }
  .form-field label { display: block; font-weight: var(--glass-weight-medium); margin-bottom: var(--glass-space-1); color: var(--glass-text-primary); font-size: var(--glass-type-sm); }
  .checkbox-group { display: flex; flex-wrap: wrap; gap: var(--glass-space-3); }
  .checkbox-label { display: flex; align-items: center; gap: var(--glass-space-2); font-weight: var(--glass-weight-normal); cursor: pointer; font-size: var(--glass-type-base); }
  .checkbox-field { margin-top: var(--glass-space-2); }
  .modal-actions { display: flex; justify-content: flex-end; gap: var(--glass-space-2); margin-top: var(--glass-space-4); padding-top: var(--glass-space-3); border-top: 1px solid var(--glass-border-subtle); }
  .filter-row { display: flex; gap: var(--glass-space-3); align-items: center; margin-bottom: var(--glass-space-4); flex-wrap: wrap; }
  .skeleton-table { margin-top: var(--glass-space-3); }
  .row-actions { display: flex; gap: var(--glass-space-2); flex-wrap: wrap; }
  .row-between { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: var(--glass-space-4); }
  .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: var(--glass-space-4); margin: var(--glass-space-4) 0; }
  .kpi-card { padding: var(--glass-space-4); border-radius: var(--glass-radius-md); background: var(--glass-surface-fill); border: 1px solid transparent; background-image: var(--glass-border); background-origin: border-box; }
  .kpi-label { display: block; font-size: var(--glass-type-xs); color: var(--glass-text-muted); margin-bottom: var(--glass-space-1); }
  .kpi-value { font-size: var(--glass-type-2xl); font-weight: var(--glass-weight-semibold); color: var(--glass-text-primary); }
  .muted { color: var(--glass-text-muted); font-size: var(--glass-type-sm); }
  .result-text { color: var(--glass-text-muted); }
  .glass-notice { padding: var(--glass-space-3) var(--glass-space-4); border-radius: var(--glass-radius-sm); font-size: var(--glass-type-sm); line-height: 1.5; margin: var(--glass-space-3) 0; border: 1px solid transparent; background-image: var(--glass-border); background-origin: border-box; background: var(--glass-surface-fill); }
  .glass-notice--danger { border-color: var(--glass-status-danger-border); color: var(--glass-status-danger); background: var(--glass-status-danger-bg); box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-danger-glow); }
  .glass-notice--ok { border-color: var(--glass-status-protected-border); color: var(--glass-status-protected); background: var(--glass-status-protected-bg); box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-protected-glow); }
  @media (max-width: 768px) {
    .form-grid { grid-template-columns: 1fr; }
    .filter-row { flex-direction: column; align-items: stretch; }
  }
</style>
