<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { ruruApi, type ApiUsageExport, type ApiUsageExportsResponse, type ApiClient } from '../lib/api';
  import DataState from '../lib/DataState.svelte';
  import { Badge, Button, Card, InfoTip, PageHeader, Select, Table } from '../lib/ui';
  import help from '../lib/help/usage';

  interface Props {
    clients: ApiClient[];
    currentAdmin?: { role: string } | null;
  }

  let { clients, currentAdmin = null }: Props = $props();

  const isMSP = $derived(currentAdmin?.role === 'owner' || currentAdmin?.role === 'msp_admin');

  let selectedClientId = $state<string>('');
  let exports = $state<ApiUsageExport[]>([]);
  let exportsLoading = $state(false);
  let exportsErr = $state('');

  let year = $state(String(new Date().getFullYear()));
  let month = $state(String(new Date().getMonth() + 1));
  let computeLoading = $state(false);
  let computeErr = $state('');
  let computeSuccess = $state('');

  let csvExportLoading = $state(false);
  let csvExportErr = $state('');

  const months = [
    { value: '1', label: 'January' },
    { value: '2', label: 'February' },
    { value: '3', label: 'March' },
    { value: '4', label: 'April' },
    { value: '5', label: 'May' },
    { value: '6', label: 'June' },
    { value: '7', label: 'July' },
    { value: '8', label: 'August' },
    { value: '9', label: 'September' },
    { value: '10', label: 'October' },
    { value: '11', label: 'November' },
    { value: '12', label: 'December' },
  ];

  const years = Array.from({ length: 10 }, (_, i) => String(new Date().getFullYear() - i));

  async function loadExports(): Promise<void> {
    if (!selectedClientId) return;
    exportsLoading = true;
    exportsErr = '';
    try {
      const res: ApiUsageExportsResponse = await ruruApi.listClientUsageExports(selectedClientId);
      exports = res.exports ?? [];
    } catch (err) {
      exportsErr = err instanceof Error ? err.message : 'Failed to load usage exports.';
    } finally {
      exportsLoading = false;
    }
  }

  async function handleCompute(): Promise<void> {
    if (!selectedClientId) return;
    computeLoading = true;
    computeErr = '';
    computeSuccess = '';
    try {
      await ruruApi.computeUsageExport(selectedClientId, Number(year), Number(month));
      computeSuccess = `Usage computed for ${months.find(m => m.value === month)?.label} ${year}.`;
      await loadExports();
    } catch (err) {
      computeErr = err instanceof Error ? err.message : 'Failed to compute usage.';
    } finally {
      computeLoading = false;
    }
  }

  async function handleExportCSV(): Promise<void> {
    csvExportLoading = true;
    csvExportErr = '';
    try {
      const blob = await ruruApi.exportUsageCSV(Number(year), Number(month));
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `usage-export-${year}-${String(month).padStart(2, '0')}.csv`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    } catch (err) {
      csvExportErr = err instanceof Error ? err.message : 'Failed to export CSV.';
    } finally {
      csvExportLoading = false;
    }
  }

  function formatMonth(y: string, m: string): string {
    return `${months.find(x => x.value === m)?.label} ${y}`;
  }

  $effect(() => {
    loadExports();
  });

  $effect(() => {
    if (clients.length > 0 && !selectedClientId) {
      selectedClientId = clients[0]?.id ?? '';
    }
  });
</script>

<PageHeader title="Usage export" detail="Per Client per month protected device counts, edition type, and features in use for MSP billing." {help} />

<Card heading="Select Client">
  <div class="glass-form-row">
    <Select
      id="usage-client-select"
      label="Client"
      options={clients.map(c => ({ value: c.id, label: c.name }))}
      bind:value={selectedClientId}
      disabled={clients.length === 0}
    />
  </div>
  {#if clients.length === 0}
    <p class="glass-text-muted">No Clients available.</p>
  {/if}
</Card>

{#if selectedClientId}
  <Card heading="Compute usage export">
    <p class="card-desc">Generate a usage snapshot for the selected Client and month. The snapshot records protected device counts (peak and average), edition type, and features in use.</p>

    <div class="glass-form-row">
      <Select
        id="usage-year"
        label="Year"
        options={years.map(y => ({ value: String(y), label: String(y) }))}
        bind:value={year}
      />
      <Select
        id="usage-month"
        label="Month"
        options={months.map(m => ({ value: String(m.value), label: m.label }))}
        bind:value={month}
      />
    </div>

    <div class="glass-action-row">
      <Button variant="secondary" loading={computeLoading} onclick={() => void handleCompute()} disabled={!isMSP}>
        {computeLoading ? 'Computing...' : 'Compute usage'}
      </Button>
      {#if isMSP}
        <InfoTip text="MSP owner or admin role required to compute usage exports." />
      {:else}
        <InfoTip text="Only MSP owner or admin can compute usage exports." />
      {/if}
    </div>

    {#if computeErr}
      <div class="glass-notice glass-notice--warning" role="alert">{computeErr}</div>
    {/if}
    {#if computeSuccess}
      <div class="glass-notice glass-notice--success" role="status">{computeSuccess}</div>
    {/if}
  </Card>

  <Card heading={`Usage exports for selected Client (${exports.length})`}>
    {#if exportsLoading}
      <DataState state="loading" title="Loading usage exports" detail="Usage exports are being refreshed." />
    {:else if exportsErr}
      <DataState state="error" title="Could not load usage exports" detail={exportsErr} />
    {:else if exports.length === 0}
      <DataState state="empty" title="No usage exports yet" detail="Click Compute usage to generate a snapshot for a month." />
    {:else}
      <Table
        columns={[
          { key: 'period', label: 'Period' },
          { key: 'peak', label: 'Protected devices (peak)' },
          { key: 'avg', label: 'Protected devices (avg)' },
          { key: 'edition', label: 'Edition type' },
          { key: 'features', label: 'Features in use' },
          { key: 'total', label: 'Total devices' },
          { key: 'computed', label: 'Computed at', nowrap: true },
        ]}
        rows={exports.map((exp) => ({
          period: formatMonth(String(exp.period_year), String(exp.period_month)),
          peak: exp.protected_devices_peak,
          avg: exp.protected_devices_avg,
          edition: exp.edition_type,
          features: exp.features_in_use.join('\n'),
          total: exp.total_devices,
          computed: new Date(exp.computed_at).toLocaleString(),
        }))}
        caption="Usage export snapshots for the selected Client"
      >
        {#snippet cell(row, col)}
          {#if col === 'period'}
            <strong>{row['period']}</strong>
          {:else if col === 'edition'}
            <Badge tone={row['edition'] === 'home' ? 'info' : 'protected'}>{row['edition']}</Badge>
          {:else if col === 'features'}
            {#if row['features']}
              <div class="glass-feature-badges">
                {#each String(row.features).split('\n') as feat (feat)}
                  <Badge tone="default">{feat}</Badge>
                {/each}
              </div>
            {:else}
              <span class="glass-text-muted">None</span>
            {/if}
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
      <InfoTip text="Protected device counts are approximated from each device's last check-in time. Devices online during the month but checking in before or after are not counted. True peak/average requires historical tracking." />
    {/if}
  </Card>

  {#if isMSP}
    <Card heading="Export all Clients as CSV">
      <p class="card-desc">Download a CSV file with usage data for all Clients you have access to for the selected month. This file can be imported into HaloPSA, ConnectWise, Autotask, or spreadsheet software for billing.</p>

      <div class="glass-form-row">
        <Select
          id="csv-year"
          label="Year"
          options={years.map(y => ({ value: String(y), label: String(y) }))}
          bind:value={year}
        />
        <Select
          id="csv-month"
          label="Month"
          options={months.map(m => ({ value: String(m.value), label: m.label }))}
          bind:value={month}
        />
      </div>

      <div class="glass-action-row">
        <Button variant="secondary" loading={csvExportLoading} onclick={() => void handleExportCSV()}>
          {csvExportLoading ? 'Exporting...' : 'Export CSV'}
        </Button>
        <InfoTip text="Exports usage for all Clients in your MSP scope for the selected month." />
      </div>

      {#if csvExportErr}
        <div class="glass-notice glass-notice--warning" role="alert">{csvExportErr}</div>
      {/if}
    </Card>
  {/if}
{/if}

<style>
  .card-desc {
    color: var(--glass-text-muted);
    margin-bottom: var(--glass-space-4);
    font-size: var(--glass-type-base);
  }
  .glass-form-row {
    display: flex;
    gap: var(--glass-space-4);
    flex-wrap: wrap;
    align-items: flex-end;
  }
  .glass-action-row {
    display: flex;
    gap: var(--glass-space-3);
    margin-top: var(--glass-space-4);
    align-items: center;
    flex-wrap: wrap;
  }
  .glass-text-muted {
    color: var(--glass-text-muted);
    font-size: var(--glass-type-sm);
  }
  .glass-feature-badges {
    display: flex;
    gap: var(--glass-space-2);
    flex-wrap: wrap;
  }
  .glass-notice {
    padding: var(--glass-space-3) var(--glass-space-4);
    border-radius: var(--glass-radius-sm);
    font-size: var(--glass-type-sm);
    line-height: 1.5;
  }
  .glass-notice--success {
    background: var(--glass-status-protected-bg);
    border: 1px solid var(--glass-status-protected-border);
    color: var(--glass-status-protected);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-protected-glow);
  }
  .glass-notice--warning {
    background: var(--glass-status-warning-bg);
    border: 1px solid var(--glass-status-warning-border);
    color: var(--glass-status-warning);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-warning-glow);
  }
</style>
