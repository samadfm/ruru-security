<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import {
    ruruApi,
    type ApiFleetFilterOption,
    type ApiFleetMonitoringDevice,
  } from '../lib/api';
  import { formatRelativeTime } from '../lib/time';
  import {
    Button,
    EmptyState,
    LoadError,
    PageHeader,
    Skeleton,
    StatusPill,
  } from '../lib/ui';

  interface Props {
    onOpenDevice: (clientId: string, deviceId: string) => void;
  }

  let { onOpenDevice }: Props = $props();

  let devices = $state<ApiFleetMonitoringDevice[]>([]);
  let sites = $state<ApiFleetFilterOption[]>([]);
  let groups = $state<ApiFleetFilterOption[]>([]);
  let loading = $state(true);
  let refreshing = $state(false);
  let error = $state('');

  let siteFilter = $state('');
  let groupFilter = $state('');
  let searchQuery = $state('');
  let sortBy = $state<'most-loaded' | 'cpu' | 'ram' | 'disk' | 'name'>('most-loaded');

  function ramPct(dev: ApiFleetMonitoringDevice): number {
    const m = dev.latest;
    if (!m || m.ram_total_bytes <= 0) return 0;
    return Math.min(100, Math.round((m.ram_used_bytes * 1000) / m.ram_total_bytes) / 10);
  }

  function cpuPct(dev: ApiFleetMonitoringDevice): number {
    return dev.latest ? Math.min(100, Math.max(0, dev.latest.cpu_pct)) : 0;
  }

  function diskPct(dev: ApiFleetMonitoringDevice): number {
    return dev.latest ? Math.min(100, Math.max(0, dev.latest.disk_used_pct)) : 0;
  }

  function peakLoad(dev: ApiFleetMonitoringDevice): number {
    if (!dev.latest) return -1;
    return Math.max(cpuPct(dev), ramPct(dev), diskPct(dev));
  }

  function gaugeStrokeColor(pct: number): string {
    if (pct >= 90) return 'var(--glass-status-danger)';
    if (pct >= 70) return 'var(--glass-status-warning)';
    return 'var(--glass-status-protected)';
  }

  function gaugeDashOffset(pct: number): number {
    const radius = 26;
    const circumference = 2 * Math.PI * radius;
    const clamped = Math.max(0, Math.min(100, pct));
    return circumference * (1 - clamped / 100);
  }

  const gaugeCircumference = 2 * Math.PI * 26;

  async function loadFleet(silent = false) {
    if (silent) {
      refreshing = true;
    } else {
      loading = true;
    }
    error = '';
    try {
      const res = await ruruApi.getFleetMonitoring({
        site_id: siteFilter || undefined,
        group_id: groupFilter || undefined,
      });
      devices = res.devices ?? [];
      sites = res.sites ?? [];
      groups = res.groups ?? [];
    } catch (e) {
      error = e instanceof Error ? e.message : 'Could not load fleet monitoring data.';
    } finally {
      loading = false;
      refreshing = false;
    }
  }

  let filteredAndSorted = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    const list = devices.filter((d) => {
      if (!q) return true;
      return (
        d.hostname.toLowerCase().includes(q) ||
        (d.site_name ?? '').toLowerCase().includes(q) ||
        (d.group_name ?? '').toLowerCase().includes(q)
      );
    });
    return [...list].sort((a, b) => {
      switch (sortBy) {
        case 'cpu':
          return cpuPct(b) - cpuPct(a) || a.hostname.localeCompare(b.hostname);
        case 'ram':
          return ramPct(b) - ramPct(a) || a.hostname.localeCompare(b.hostname);
        case 'disk':
          return diskPct(b) - diskPct(a) || a.hostname.localeCompare(b.hostname);
        case 'name':
          return a.hostname.localeCompare(b.hostname);
        default:
          return peakLoad(b) - peakLoad(a) || a.hostname.localeCompare(b.hostname);
      }
    });
  });

  let highLoadCount = $derived(
    filteredAndSorted.filter((d) => peakLoad(d) >= 85).length
  );
  let onlineCount = $derived(
    filteredAndSorted.filter((d) => d.online).length
  );

  onMount(() => {
    void loadFleet();
  });
</script>

<div class="monitoring-page">
  <PageHeader
    title="Monitoring"
    detail="Live and historical CPU, memory, and disk load across your devices."
  >
    {#snippet actions()}
      <Button variant="secondary" size="sm" disabled={refreshing} onclick={() => loadFleet(true)}>
        {refreshing ? 'Refreshing...' : 'Refresh'}
      </Button>
    {/snippet}
  </PageHeader>

  <section class="mon-summary-row" aria-label="Fleet monitoring summary">
    <div class="mon-summary-card">
      <span class="mon-summary-label">Devices shown</span>
      <strong class="mon-summary-value">{filteredAndSorted.length}</strong>
    </div>
    <div class="mon-summary-card">
      <span class="mon-summary-label">Online</span>
      <strong class="mon-summary-value">{onlineCount}</strong>
    </div>
    <div class="mon-summary-card">
      <span class="mon-summary-label">High load (85%+)</span>
      <strong class="mon-summary-value">{highLoadCount}</strong>
    </div>
  </section>

  <section class="mon-toolbar" aria-label="Monitoring filters and sorting">
    <label class="mon-filter">
      <span>Search</span>
      <input
        type="search"
        bind:value={searchQuery}
        placeholder="Filter by device name"
        aria-label="Filter devices by name"
      />
    </label>

    <label class="mon-filter">
      <span>Site</span>
      <select
        bind:value={siteFilter}
        aria-label="Filter by Site"
        onchange={() => loadFleet(true)}
      >
        <option value="">All Sites</option>
        {#each sites as site (site.id)}
          <option value={site.id}>{site.name}</option>
        {/each}
      </select>
    </label>

    <label class="mon-filter">
      <span>Group</span>
      <select
        bind:value={groupFilter}
        aria-label="Filter by Group"
        onchange={() => loadFleet(true)}
      >
        <option value="">All Groups</option>
        {#each groups as grp (grp.id)}
          <option value={grp.id}>{grp.name}</option>
        {/each}
      </select>
    </label>

    <label class="mon-filter">
      <span>Sort by</span>
      <select bind:value={sortBy} aria-label="Sort devices">
        <option value="most-loaded">Most loaded</option>
        <option value="cpu">Highest CPU</option>
        <option value="ram">Highest memory</option>
        <option value="disk">Highest disk</option>
        <option value="name">Device name</option>
      </select>
    </label>
  </section>

  {#if loading}
    <div class="mon-grid">
      <Skeleton lines={4} label="Loading fleet monitoring" />
      <Skeleton lines={4} label="Loading fleet monitoring" />
      <Skeleton lines={4} label="Loading fleet monitoring" />
    </div>
  {:else if error}
    <LoadError status={null} message={error} onRetry={() => loadFleet()} />
  {:else if filteredAndSorted.length === 0}
    <EmptyState
      title="No devices match these filters"
      detail="Enroll a device or clear the Site, Group, or search filters to see fleet performance."
    />
  {:else}
    <div class="mon-grid" role="list" aria-label="Fleet device load grid">
      {#each filteredAndSorted as dev (dev.device_id)}
        {@const cpu = cpuPct(dev)}
        {@const ram = ramPct(dev)}
        {@const disk = diskPct(dev)}
        <div role="listitem">
          <button
            type="button"
            class="mon-device-card"
            onclick={() => onOpenDevice(dev.tenant_id, dev.device_id)}
            aria-label="Open performance details for {dev.hostname}"
          >
            <div class="mon-device-top">
              <div class="mon-device-identity">
                <span class="mon-device-name">{dev.hostname}</span>
                <span class="mon-device-meta">
                  {#if dev.site_name}{dev.site_name}{/if}
                  {#if dev.site_name && dev.group_name} · {/if}
                  {#if dev.group_name}{dev.group_name}{/if}
                  {#if !dev.site_name && !dev.group_name}{dev.os_name || 'Device'}{/if}
                </span>
              </div>
              <StatusPill tone={dev.online ? 'good' : 'warning'}>
                {dev.online ? 'Online' : 'Offline'}
              </StatusPill>
            </div>

            {#if dev.latest}
              <div class="mon-gauges">
                {#each [
                  { label: 'CPU', value: cpu },
                  { label: 'RAM', value: ram },
                  { label: 'Disk', value: disk },
                ] as g (g.label)}
                  <div class="mon-gauge">
                    <svg viewBox="0 0 64 64" width="64" height="64" aria-hidden="true">
                      <circle cx="32" cy="32" r="26" class="mon-gauge-track" />
                      <circle
                        cx="32"
                        cy="32"
                        r="26"
                        class="mon-gauge-fill"
                        stroke={gaugeStrokeColor(g.value)}
                        stroke-dasharray={gaugeCircumference}
                        stroke-dashoffset={gaugeDashOffset(g.value)}
                      />
                      <text x="32" y="36" text-anchor="middle" class="mon-gauge-value">
                        {Math.round(g.value)}%
                      </text>
                    </svg>
                    <span class="mon-gauge-label">{g.label}</span>
                  </div>
                {/each}
              </div>
              <div class="mon-device-footer">
                <span>Updated {formatRelativeTime(dev.latest.sampled_at)}</span>
                <span class="mon-open-hint">View charts</span>
              </div>
            {:else}
              <p class="mon-no-samples">Waiting for first performance sample.</p>
            {/if}
          </button>
        </div>
      {/each}
    </div>
  {/if}
</div>

<style>
  .monitoring-page {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-5);
  }
  .mon-summary-row {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: var(--glass-space-3);
  }
  .mon-summary-card {
    background: var(--glass-surface-fill);
    border: 1px solid var(--glass-border-subtle);
    border-radius: var(--glass-radius-md);
    padding: var(--glass-space-4);
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-1);
  }
  .mon-summary-label {
    font-size: var(--glass-type-sm);
    color: var(--glass-text-muted);
  }
  .mon-summary-value {
    font-size: var(--glass-type-2xl);
    color: var(--glass-text-primary);
  }
  .mon-toolbar {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: var(--glass-space-3);
    background: var(--glass-surface-fill);
    border: 1px solid var(--glass-border-subtle);
    border-radius: var(--glass-radius-md);
    padding: var(--glass-space-4);
  }
  .mon-filter {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-1);
    font-size: var(--glass-type-sm);
    color: var(--glass-text-secondary);
  }
  .mon-filter input,
  .mon-filter select {
    background: var(--glass-surface-fill-hover);
    color: var(--glass-text-primary);
    border: 1px solid var(--glass-border-subtle);
    border-radius: var(--glass-radius-sm);
    padding: var(--glass-space-2) var(--glass-space-3);
    font-size: var(--glass-type-base);
  }
  .mon-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
    gap: var(--glass-space-4);
  }
  .mon-device-card {
    width: 100%;
    text-align: left;
    background: var(--glass-surface-fill);
    border: 1px solid var(--glass-border-subtle);
    border-radius: var(--glass-radius-md);
    padding: var(--glass-space-4);
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-4);
    cursor: pointer;
    color: var(--glass-text-primary);
  }
  .mon-device-card:hover {
    background: var(--glass-surface-fill-hover);
  }
  .mon-device-top {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: var(--glass-space-2);
  }
  .mon-device-identity {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-1);
    min-width: 0;
  }
  .mon-device-name {
    font-size: var(--glass-type-md);
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-primary);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .mon-device-meta {
    font-size: var(--glass-type-sm);
    color: var(--glass-text-muted);
  }
  .mon-gauges {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: var(--glass-space-2);
    justify-items: center;
  }
  .mon-gauge {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: var(--glass-space-1);
  }
  .mon-gauge-track {
    fill: none;
    stroke: var(--glass-border-subtle);
    stroke-width: 6;
  }
  .mon-gauge-fill {
    fill: none;
    stroke-width: 6;
    stroke-linecap: round;
    transform: rotate(-90deg);
    transform-origin: 32px 32px;
  }
  .mon-gauge-value {
    fill: var(--glass-text-primary);
    font-size: 12px;
    font-weight: 600;
  }
  .mon-gauge-label {
    font-size: var(--glass-type-sm);
    color: var(--glass-text-secondary);
  }
  .mon-device-footer {
    display: flex;
    justify-content: space-between;
    align-items: center;
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
  }
  .mon-open-hint {
    color: var(--ui-accent);
    font-weight: var(--glass-weight-medium);
  }
  .mon-no-samples {
    margin: var(--glass-space-4) 0;
    font-size: var(--glass-type-sm);
    color: var(--glass-text-muted);
    text-align: center;
  }
</style>
