<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { ruruApi, type ApiCVEClientResponse, type ApiCVEFleetResponse, type ApiCVEDeviceResponse, type ApiCVEAffectedDevicesResponse, type ApiCVEAffectedDevice, type ApiSoftwareCatalogueEntry, type ApiClientSoftwareCatalogueEntry, type ApiDevice } from '../lib/api';
  import PageHeader from '../lib/ui/PageHeader.svelte';
  import Tabs from '../lib/ui/Tabs.svelte';
  import Button from '../lib/ui/Button.svelte';
  import Input from '../lib/ui/Input.svelte';
  import Modal from '../lib/ui/Modal.svelte';
  import Skeleton from '../lib/ui/Skeleton.svelte';
  import Badge from '../lib/ui/Badge.svelte';
  import SignedCommandModal from '../components/SignedCommandModal.svelte';
  import Table from '../lib/ui/Table.svelte';

  interface Props {
    devices: ApiDevice[];
    clientId?: string;
    isMSP?: boolean;
    onOpenDevice?: (deviceId: string) => void;
  }

  let { devices, clientId = '', isMSP = false, onOpenDevice }: Props = $props();

  type TabName = 'cves' | 'devices' | 'clients';
  let activeTab = $state<TabName>('cves');

  const MAX_SEARCH_LENGTH = 200;

  let scope = $state<'client' | 'fleet'>('client');
  let loading = $state(false);
  let loadError = $state('');
  let clientReport = $state<ApiCVEClientResponse | null>(null);
  let fleetReport = $state<ApiCVEFleetResponse | null>(null);
  let severityFilter = $state<'All' | 'Critical' | 'High' | 'Medium' | 'Low'>('All');
  let exploitedFilter = $state(false);
  let searchQuery = $state('');

  function setSearchQuery(event: Event): void {
    const target = event.target as HTMLInputElement;
    searchQuery = target.value.slice(0, MAX_SEARCH_LENGTH);
  }

  // Device CVE detail modal
  let showDeviceCVEModal = $state(false);
  let deviceCVEModalData = $state<ApiCVEDeviceResponse | null>(null);

  // CVE affected devices modal
  let showCVEAffectedDevicesModal = $state(false);
  let cveAffectedDevicesData = $state<ApiCVEAffectedDevicesResponse | null>(null);

  // Software catalogue for upgrade
  let softwareCatalogue = $state<ApiSoftwareCatalogueEntry[]>([]);
  let clientSoftwareCatalogue = $state<ApiClientSoftwareCatalogueEntry[]>([]);
  let loadingCatalogue = $state(false);

  // Signed command modal for upgrade
  let showSignedCommandModal = $state(false);
  let signedCommandAction = $state('');
  let signedCommandLabel = $state('');
  let signedCommandTargetIds = $state<string[]>([]);
  let signedCommandTargetNames = $state<string[]>([]);
  let signedCommandParams = $state<Record<string, unknown>>({});

  async function loadClientCVEs(): Promise<void> {
    if (!clientId) return;
    loading = true;
    loadError = '';
    try {
      clientReport = await ruruApi.getClientCVEs(clientId, severityFilter !== 'All' ? severityFilter : undefined, exploitedFilter);
    } catch (err) {
      loadError = err instanceof Error ? err.message : 'Unable to load CVE data.';
    } finally {
      loading = false;
    }
  }

  async function loadFleetCVEs(): Promise<void> {
    loading = true;
    loadError = '';
    try {
      fleetReport = await ruruApi.getFleetCVEs(severityFilter !== 'All' ? severityFilter : undefined, exploitedFilter);
    } catch (err) {
      loadError = err instanceof Error ? err.message : 'Unable to load fleet CVE data.';
    } finally {
      loading = false;
    }
  }

  async function loadCatalogue(): Promise<void> {
    loadingCatalogue = true;
    try {
      const [catRes, clientCatRes] = await Promise.all([
        ruruApi.listSoftwareCatalogue(),
        clientId ? ruruApi.listClientSoftwareCatalogue(clientId) : { entries: [] as ApiClientSoftwareCatalogueEntry[] },
      ]);
      softwareCatalogue = catRes.entries.filter((e) => e.is_enabled);
      clientSoftwareCatalogue = clientCatRes.entries;
    } catch {
      // The software catalogue is behind a preview feature flag and MSP scope.
      // Degrade gracefully: no catalogue means no upgrade actions, not an error.
      softwareCatalogue = [];
      clientSoftwareCatalogue = [];
    } finally {
      loadingCatalogue = false;
    }
  }

  $effect(() => {
    if (activeTab === 'cves') {
      if (scope === 'fleet' && isMSP) {
        loadFleetCVEs();
      } else if (clientId) {
        loadClientCVEs();
      } else {
        loadFleetCVEs();
      }
    }
    if (activeTab === 'clients' && isMSP) {
      loadFleetCVEs();
    }
    if (activeTab === 'devices' || activeTab === 'clients') {
      loadCatalogue();
    }
  });

  $effect(() => {
    if (activeTab === 'cves') {
      if (scope === 'fleet' && isMSP) {
        loadFleetCVEs();
      } else if (clientId) {
        loadClientCVEs();
      }
    }
  });

  const tabList = $derived([
    { id: 'cves', label: 'Vulnerabilities' },
    { id: 'devices', label: 'By Device', disabled: !clientId },
    { id: 'clients', label: 'By Client', disabled: !isMSP && !clientId },
  ]);

  function tabChange(tabId: string): void {
    activeTab = tabId as TabName;
  }

  // Client/Device CVE report items
  const clientItems = $derived.by(() => {
    const items = clientReport?.items ?? [];
    const q = searchQuery.trim().toLowerCase();
    return items.filter((item) => {
      if (severityFilter !== 'All' && item.max_severity !== severityFilter) {
        return false;
      }
      if (exploitedFilter && !item.any_exploited) {
        return false;
      }
      if (!q) return true;
      return (
        item.cve_id.toLowerCase().includes(q) ||
        item.osv_id.toLowerCase().includes(q) ||
        item.client_name.toLowerCase().includes(q) ||
        item.summary.toLowerCase().includes(q)
      );
    });
  });

  const fleetItems = $derived.by(() => {
    const items = fleetReport?.items ?? [];
    const q = searchQuery.trim().toLowerCase();
    return items.filter((item) => {
      if (severityFilter !== 'All' && item.max_severity !== severityFilter) {
        return false;
      }
      if (exploitedFilter && !item.any_exploited) {
        return false;
      }
      if (!q) return true;
      return (
        item.cve_id.toLowerCase().includes(q) ||
        item.osv_id.toLowerCase().includes(q) ||
        item.client_name.toLowerCase().includes(q) ||
        item.summary.toLowerCase().includes(q)
      );
    });
  });

  // Group fleet items by client for the "By Client" tab
  const clientGroupedItems = $derived.by(() => {
    const items = fleetItems;
    const grouped: Record<string, { clientId: string; clientName: string; cves: typeof items; total: number; critical: number; high: number; exploited: number; updatable: number }> = {};
    for (const item of items) {
      const existing = grouped[item.client_id];
      if (existing) {
        existing.cves.push(item);
        existing.total++;
        if (item.max_severity === 'Critical') existing.critical++;
        else if (item.max_severity === 'High') existing.high++;
        if (item.any_exploited) existing.exploited++;
        if (item.updatable_device_count > 0) existing.updatable++;
      } else {
        grouped[item.client_id] = {
          clientId: item.client_id,
          clientName: item.client_name,
          cves: [item],
          total: 1,
          critical: item.max_severity === 'Critical' ? 1 : 0,
          high: item.max_severity === 'High' ? 1 : 0,
          exploited: item.any_exploited ? 1 : 0,
          updatable: item.updatable_device_count > 0 ? 1 : 0,
        };
      }
    }
    return Object.values(grouped).sort((a, b) => b.critical - a.critical || b.high - a.high || b.total - a.total);
  });

  async function openDeviceCVEModal(device: ApiDevice): Promise<void> {
    if (!clientId) return;
    try {
      const resp = await ruruApi.getDeviceCVEs(clientId, device.id, severityFilter !== 'All' ? severityFilter : undefined, exploitedFilter);
      deviceCVEModalData = resp;
      showDeviceCVEModal = true;
    } catch (err) {
      console.error('Failed to load device CVEs:', err);
    }
  }

  function closeDeviceCVEModal(): void {
    showDeviceCVEModal = false;
    deviceCVEModalData = null;
  }

  async function openCVEAffectedDevicesModal(cveId: string): Promise<void> {
    if (!clientId) return;
    try {
      const resp = await ruruApi.getCVEAffectedDevices(clientId, cveId);
      cveAffectedDevicesData = resp;
      showCVEAffectedDevicesModal = true;
    } catch (err) {
      console.error('Failed to load affected devices:', err);
    }
  }

  function closeCVEAffectedDevicesModal(): void {
    showCVEAffectedDevicesModal = false;
    cveAffectedDevicesData = null;
  }

  function triggerSoftwareUpgrade(affectedDevice: ApiCVEAffectedDevice): void {
    if (!clientId) return;
    // Find matching catalogue entry
    const entry = clientSoftwareCatalogue
      .map((c) => softwareCatalogue.find((s) => s.id === c.catalogue_id))
      .find(
        (s) =>
          s &&
          (s.package_id.toLowerCase() === affectedDevice.package_name.toLowerCase() ||
            s.display_name.toLowerCase() === affectedDevice.package_name.toLowerCase()) &&
          s.version !== affectedDevice.package_version
      );
    if (!entry) {
      console.warn('No matching catalogue entry for upgrade');
      return;
    }
    openSignedCommandModal(
      'software.upgrade',
      `Upgrade ${entry.display_name}`,
      [affectedDevice.device_id],
      [affectedDevice.hostname],
      {
        package_id: entry.package_id,
        source: entry.source,
        target_version: entry.version,
        installer_sha256: entry.installer_sha256,
      }
    );
  }

  function openSignedCommandModal(action: string, label: string, targetIds: string[], targetNames: string[], params?: Record<string, unknown>): void {
    signedCommandAction = action;
    signedCommandLabel = label;
    signedCommandTargetIds = targetIds;
    signedCommandTargetNames = targetNames;
    signedCommandParams = params ?? {};
    showSignedCommandModal = true;
  }

  async function onSignedCommandComplete(): Promise<void> {
    showSignedCommandModal = false;
    signedCommandParams = {};
  }

  function severityBadgeClass(sev: string): string {
    if (sev === 'Critical') return 'danger';
    if (sev === 'High') return 'danger';
    if (sev === 'Medium') return 'warning';
    if (sev === 'Low') return 'protected';
    return 'info';
  }

  function exploitedBadgeClass(exploited: boolean): string {
    return exploited ? 'danger' : 'protected';
  }

  function formatDate(dateStr: string): string {
    try {
      return new Date(dateStr).toLocaleString();
    } catch {
      return dateStr;
    }
  }
</script>

<PageHeader title="Vulnerability Management" detail="View known vulnerabilities (CVEs) in installed third-party applications, matched against the OSV database. Ranked by severity and known exploited status." />

{#if loadError}
  <div class="glass-notice glass-notice--danger" role="alert">
    {loadError} <Button variant="secondary" onclick={() => {
      if (activeTab === 'cves') {
        if (scope === 'fleet' && isMSP) {
          loadFleetCVEs();
        } else if (clientId) {
          loadClientCVEs();
        }
      } else if (activeTab === 'clients' && isMSP) {
        loadFleetCVEs();
      } else if (activeTab === 'devices' || activeTab === 'clients') {
        loadCatalogue();
      }
    }}>Try again</Button></div>
{/if}

<Tabs tabs={tabList} active={activeTab} onchange={tabChange} />

<!-- Vulnerabilities Tab -->
{#if activeTab === 'cves'}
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
        <Button variant="secondary" disabled={loading} onclick={() => {
          if (scope === 'fleet' && isMSP) {
            loadFleetCVEs();
          } else if (clientId) {
            loadClientCVEs();
          }
        }}>
          {loading ? 'Refreshing...' : 'Refresh'}
        </Button>
      </div>
    </div>

    {#if (scope === 'fleet' && isMSP ? fleetReport : clientReport)}
      <div class="kpi-grid">
        <div class="kpi-card">
          <span class="kpi-label">Total CVE matches</span>
          <strong class="kpi-value">{(scope === 'fleet' && isMSP ? fleetReport?.totals.total_cve_matches : clientReport?.totals.total_cve_matches) ?? 0}</strong>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">Critical</span>
          <strong class="kpi-value">{(scope === 'fleet' && isMSP ? fleetReport?.totals.critical_count : clientReport?.totals.critical_count) ?? 0}</strong>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">High</span>
          <strong class="kpi-value">{(scope === 'fleet' && isMSP ? fleetReport?.totals.high_count : clientReport?.totals.high_count) ?? 0}</strong>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">Exploited</span>
          <strong class="kpi-value">{(scope === 'fleet' && isMSP ? fleetReport?.totals.exploited_count : clientReport?.totals.exploited_count) ?? 0}</strong>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">Updatable</span>
          <strong class="kpi-value">{(scope === 'fleet' && isMSP ? fleetReport?.totals.updatable_count : clientReport?.totals.updatable_count) ?? 0}</strong>
        </div>
      </div>

      <div class="filter-row">
        <Input id="cve-search" label="Search" type="search" placeholder="Filter by CVE ID, OSV ID, client, or summary..." bind:value={searchQuery} oninput={setSearchQuery} />
        <div class="row-actions">
          {#each ['All', 'Critical', 'High', 'Medium', 'Low'] as sev (sev)}
            <Button
              variant={severityFilter === sev ? 'primary' : 'secondary'}
              onclick={() => (severityFilter = sev as 'All' | 'Critical' | 'High' | 'Medium' | 'Low')}
            >
              {sev}
            </Button>
          {/each}
          <Button
            variant={exploitedFilter ? 'primary' : 'secondary'}
            onclick={() => (exploitedFilter = !exploitedFilter)}
          >
            Exploited Only
          </Button>
        </div>
      </div>

      {#if (scope === 'fleet' && isMSP ? fleetReport?.items.length : clientReport?.items.length) === 0}
        <div class="glass-notice glass-notice--ok" role="status">
          <strong>No vulnerabilities found.</strong> All installed applications are up to date or no CVEs match the current filter.
        </div>
      {:else}
        <Table
          columns={[
            { key: 'cve_id', label: 'CVE ID' },
            { key: 'osv_id', label: 'OSV ID' },
            ...(scope === 'fleet' && isMSP ? [{ key: 'client', label: 'Client' }] : []),
            { key: 'max_severity', label: 'Max Severity' },
            { key: 'any_exploited', label: 'Exploited' },
            { key: 'affected_device_count', label: 'Affected Devices' },
            { key: 'updatable_device_count', label: 'Updatable Devices' },
            { key: 'summary', label: 'Summary' },
            { key: 'actions', label: 'Actions' },
          ]}
          rows={(scope === 'fleet' && isMSP ? fleetItems : clientItems).map((item) => ({
            id: `${item.cve_id}-${item.client_id}`,
            cve_id: item.cve_id,
            osv_id: item.osv_id,
            client: item.client_name,
            max_severity: item.max_severity,
            severityTone: severityBadgeClass(item.max_severity) as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good',
            any_exploited: item.any_exploited ? 'Yes' : 'No',
            exploitedTone: exploitedBadgeClass(item.any_exploited) as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good',
            affected_device_count: item.affected_device_count,
            updatable_device_count: item.updatable_device_count,
            summary: item.summary,
            cveId: item.cve_id,
          }))}
          caption="CVE vulnerabilities with CVE ID, OSV ID, client, severity, exploited status, affected devices, updatable devices, summary, and actions"
        >
          {#snippet cell(row, col)}
            {#if col === 'cve_id'}
              <code>{row.cve_id}</code>
            {:else if col === 'osv_id'}
              <code>{row.osv_id}</code>
            {:else if col === 'client'}
              {row.client}
            {:else if col === 'max_severity'}
              <Badge tone={row.severityTone as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good'}>{row.max_severity}</Badge>
            {:else if col === 'any_exploited'}
              <Badge tone={row.exploitedTone as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good'}>{row.any_exploited}</Badge>
            {:else if col === 'actions'}
              <Button variant="secondary" size="sm" onclick={() => openCVEAffectedDevicesModal(row.cveId as string)}>View Devices</Button>
            {:else}
              {row[col] ?? ''}
            {/if}
          {/snippet}
        </Table>
      {/if}
    {/if}
  </div>
{/if}

<!-- By Device Tab -->
{#if activeTab === 'devices' && clientId}
  <div class="tab-content">
    <div class="row-between">
      <h3>Vulnerabilities by Device</h3>
      <Button variant="secondary" disabled={loadingCatalogue} onclick={() => loadCatalogue()}>
        {loadingCatalogue ? 'Refreshing...' : 'Refresh Catalogue'}
      </Button>
    </div>

    {#if loadingCatalogue}
      <div class="skeleton-table">
        {#each Array(5) as _item, i (i)}
          <Skeleton lines={1} label="Loading" />
        {/each}
      </div>
    {:else if devices.length === 0}
      <div class="glass-notice">No devices enrolled for this client.</div>
    {:else}
      <Table
        columns={[
          { key: 'hostname', label: 'Device' },
          { key: 'os', label: 'OS' },
          { key: 'status', label: 'Status', nowrap: true },
          { key: 'cves', label: 'CVEs' },
          { key: 'actions', label: 'Actions' },
        ]}
        rows={devices.map((device) => ({
          id: device.id,
          hostname: device.hostname,
          os: `${device.os_name} ${device.os_version}`,
          status: device.online ? 'Online' : 'Offline',
          statusTone: device.online ? 'protected' : 'danger',
          cves: device.software?.length ?? 0,
          online: device.online,
        }))}
        caption="Vulnerabilities by device with hostname, OS, status, CVE count, and actions"
      >
        {#snippet cell(row, col)}
          {#if col === 'hostname'}
            {#if onOpenDevice}
              <Button variant="ghost" size="sm" onclick={() => onOpenDevice?.(row.hostname as string)}>
                {row.hostname}
              </Button>
            {:else}
              {row.hostname}
            {/if}
          {:else if col === 'status'}
            <Badge tone={row.statusTone as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good'}>{row.status}</Badge>
          {:else if col === 'actions'}
            <Button variant="secondary" size="sm" disabled={!row.online} onclick={() => openDeviceCVEModal(devices.find((d) => d.id === row.id as string)!)}>View CVEs</Button>
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
    {/if}
  </div>
{/if}

<!-- By Client Tab (MSP only) -->
{#if activeTab === 'clients' && (isMSP || clientId)}
  <div class="tab-content">
    <div class="row-between">
      <h3>Vulnerabilities by Client</h3>
    </div>

    {#if loading && isMSP}
      <div class="skeleton-table">
        {#each Array(5) as _item, i (i)}
          <Skeleton lines={1} label="Loading" />
        {/each}
      </div>
    {:else if loadError}
      <div class="glass-notice glass-notice--warn" role="alert">
        {loadError} <Button variant="secondary" onclick={() => {
          if (scope === 'fleet' && isMSP) {
            loadFleetCVEs();
          } else if (clientId) {
            loadClientCVEs();
          }
        }}>Try again</Button></div>
    {:else if clientGroupedItems.length === 0}
      <div class="glass-notice glass-notice--ok" role="status">No vulnerabilities found matching the current filter.</div>
    {:else}
      <Table
        columns={[
          { key: 'clientName', label: 'Client' },
          { key: 'total', label: 'Total CVEs' },
          { key: 'critical', label: 'Critical' },
          { key: 'high', label: 'High' },
          { key: 'exploited', label: 'Exploited' },
          { key: 'updatable', label: 'Updatable' },
        ]}
        rows={clientGroupedItems.map((group) => ({
          id: group.clientId,
          clientName: group.clientName,
          total: group.total,
          critical: group.critical,
          high: group.high,
          exploited: group.exploited,
          updatable: group.updatable,
        }))}
        caption="Vulnerabilities by client with client name, total CVEs, critical, high, exploited, and updatable counts"
      >
        {#snippet cell(row, col)}
          {#if col === 'critical'}
            <Badge tone="danger">{row.critical}</Badge>
          {:else if col === 'high'}
            <Badge tone="warning">{row.high}</Badge>
          {:else if col === 'exploited'}
            <Badge tone="danger">{row.exploited}</Badge>
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
    {/if}
  </div>
{/if}

<!-- Device CVE Modal -->
{#if showDeviceCVEModal && deviceCVEModalData}
  <Modal open={showDeviceCVEModal} title={`CVEs on ${deviceCVEModalData.hostname}`} onclose={closeDeviceCVEModal}>
    {#if deviceCVEModalData.items.length === 0}
      <div class="glass-notice glass-notice--ok" role="status">No CVEs found on this device matching the current filter.</div>
    {:else}
      <Table
        columns={[
          { key: 'package', label: 'Package' },
          { key: 'version', label: 'Version' },
          { key: 'publisher', label: 'Publisher' },
          { key: 'cve_id', label: 'CVE ID' },
          { key: 'severity', label: 'Severity' },
          { key: 'exploited', label: 'Exploited' },
          { key: 'detected', label: 'Detected', nowrap: true },
          { key: 'updatable', label: 'Updatable' },
        ]}
        rows={deviceCVEModalData.items.map((item) => ({
          id: `${item.cve_id}-${item.package_name}`,
          package: item.package_name,
          version: item.package_version,
          publisher: item.package_publisher,
          cve_id: item.cve_id,
          severity: item.severity,
          severityTone: severityBadgeClass(item.severity) as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good',
          exploited: item.exploited ? 'Yes' : 'No',
          exploitedTone: exploitedBadgeClass(item.exploited) as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good',
          detected: formatDate(item.detected_at),
          updatable: item.updatable ? 'Yes' : 'No',
        }))}
        caption="Device CVEs with package, version, publisher, CVE ID, severity, exploited, detected, and updatable status"
      >
        {#snippet cell(row, col)}
          {#if col === 'cve_id'}
            <code>{row.cve_id}</code>
          {:else if col === 'severity'}
            <Badge tone={row.severityTone as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good'}>{row.severity}</Badge>
          {:else if col === 'exploited'}
            <Badge tone={row.exploitedTone as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good'}>{row.exploited}</Badge>
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
    {/if}
  </Modal>
{/if}

<!-- CVE Affected Devices Modal -->
{#if showCVEAffectedDevicesModal && cveAffectedDevicesData}
  <Modal open={showCVEAffectedDevicesModal} title={`Devices affected by ${cveAffectedDevicesData.cve_id}`} onclose={closeCVEAffectedDevicesModal}>
    <div class="mb-16">
      <strong>CVE:</strong> {cveAffectedDevicesData.cve_id} ({cveAffectedDevicesData.osv_id})<br />
      <strong>Severity:</strong> <Badge tone={severityBadgeClass(cveAffectedDevicesData.severity) as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good'}>{cveAffectedDevicesData.severity}</Badge><br />
      <strong>Exploited:</strong> <Badge tone={exploitedBadgeClass(cveAffectedDevicesData.exploited) as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good'}>{cveAffectedDevicesData.exploited ? 'Yes' : 'No'}</Badge><br />
      <strong>Summary:</strong> {cveAffectedDevicesData.summary}
    </div>

    {#if cveAffectedDevicesData.devices.length === 0}
      <div class="glass-notice">No affected devices found.</div>
    {:else}
      <Table
        columns={[
          { key: 'hostname', label: 'Device' },
          { key: 'package', label: 'Package' },
          { key: 'version', label: 'Version' },
          { key: 'publisher', label: 'Publisher' },
          { key: 'severity', label: 'Severity' },
          { key: 'exploited', label: 'Exploited' },
          { key: 'updatable', label: 'Updatable' },
          { key: 'actions', label: 'Actions' },
        ]}
        rows={cveAffectedDevicesData.devices.map((device) => ({
          id: device.device_id,
          hostname: device.hostname,
          package: device.package_name,
          version: device.package_version,
          publisher: device.package_publisher,
          severity: device.severity,
          severityTone: severityBadgeClass(device.severity) as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good',
          exploited: device.exploited ? 'Yes' : 'No',
          exploitedTone: exploitedBadgeClass(device.exploited) as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good',
          updatable: device.updatable ? 'Yes' : 'No',
        }))}
        caption="CVE affected devices with hostname, package, version, publisher, severity, exploited, updatable, and actions"
      >
        {#snippet cell(row, col)}
          {#if col === 'actions'}
            {#if row.updatable === 'Yes'}
              <Button variant="secondary" size="sm" onclick={() => {
                const target = cveAffectedDevicesData?.devices.find((d) => d.device_id === row.id as string);
                if (target) void triggerSoftwareUpgrade(target);
              }}>Upgrade</Button>
            {:else}
              <span class="muted">-</span>
            {/if}
          {:else if col === 'severity'}
            <Badge tone={row.severityTone as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good'}>{row.severity}</Badge>
          {:else if col === 'exploited'}
            <Badge tone={row.exploitedTone as 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good'}>{row.exploited}</Badge>
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
    {/if}
  </Modal>
{/if}

<!-- Signed Command Modal for Upgrade -->
{#if showSignedCommandModal}
  <SignedCommandModal
    clientId={clientId}
    action={signedCommandAction}
    actionLabel={signedCommandLabel}
    targetIds={signedCommandTargetIds}
    targetNames={signedCommandTargetNames}
    params={signedCommandParams}
    onClose={() => { showSignedCommandModal = false; }}
    onCompleted={onSignedCommandComplete}
  />
{/if}

<style>
  .tab-content { margin-top: var(--glass-space-5); }
  .filter-row { display: flex; gap: var(--glass-space-3); align-items: center; margin-bottom: var(--glass-space-4); flex-wrap: wrap; }
  .skeleton-table { margin-top: var(--glass-space-3); }
  .row-actions { display: flex; gap: var(--glass-space-2); flex-wrap: wrap; }
  .row-between { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: var(--glass-space-4); }
  .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: var(--glass-space-4); margin: var(--glass-space-4) 0; }
  .kpi-card { padding: var(--glass-space-4); border-radius: var(--glass-radius-md); background: var(--glass-surface-fill); border: 1px solid transparent; background-image: var(--glass-border); background-origin: border-box; }
  .kpi-label { display: block; font-size: var(--glass-type-xs); color: var(--glass-text-muted); margin-bottom: var(--glass-space-1); }
  .kpi-value { font-size: var(--glass-type-2xl); font-weight: var(--glass-weight-semibold); color: var(--glass-text-primary); }
  .muted { color: var(--glass-text-muted); font-size: var(--glass-type-sm); }
  .glass-notice { padding: var(--glass-space-3) var(--glass-space-4); border-radius: var(--glass-radius-sm); font-size: var(--glass-type-sm); line-height: 1.5; margin: var(--glass-space-3) 0; border: 1px solid transparent; background-image: var(--glass-border); background-origin: border-box; background: var(--glass-surface-fill); }
  .glass-notice--danger { border-color: var(--glass-status-danger-border); color: var(--glass-status-danger); background: var(--glass-status-danger-bg); box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-danger-glow); }
  .glass-notice--warn { border-color: var(--glass-status-warning-border); color: var(--glass-status-warning); background: var(--glass-status-warning-bg); box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-warning-glow); }
  .glass-notice--ok { border-color: var(--glass-status-protected-border); color: var(--glass-status-protected); background: var(--glass-status-protected-bg); box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-protected-glow); }
  .mb-16 { margin-bottom: var(--glass-space-5); }
  @media (max-width: 768px) {
    .filter-row { flex-direction: column; align-items: stretch; }
  }
</style>
