<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import { ruruApi, type ApiDeviceMetricSample } from '../lib/api';
  import { Button, Badge, Skeleton, LoadError } from '../lib/ui';
  import MetricsChart from './MetricsChart.svelte';

  interface Props {
    deviceId: string;
    hostname: string;
  }

  let { deviceId, hostname }: Props = $props();

  type RangeKey = '1h' | '24h' | '7d';
  let selectedRange = $state<RangeKey>('1h');
  let samples = $state<ApiDeviceMetricSample[]>([]);
  let loading = $state(true);
  let error = $state('');
  let liveUntil = $state<Date | null>(null);
  let liveStarting = $state(false);
  let liveError = $state('');
  let remainingSeconds = $state(0);

  let pollTimer: ReturnType<typeof setInterval> | null = null;
  let countdownTimer: ReturnType<typeof setInterval> | null = null;

  function formatBytesPerSec(bps: number): string {
    if (!Number.isFinite(bps) || bps <= 0) return '0 B/s';
    if (bps >= 1024 * 1024 * 1024) return `${(bps / (1024 * 1024 * 1024)).toFixed(1)} GB/s`;
    if (bps >= 1024 * 1024) return `${(bps / (1024 * 1024)).toFixed(1)} MB/s`;
    if (bps >= 1024) return `${(bps / 1024).toFixed(0)} KB/s`;
    return `${Math.round(bps)} B/s`;
  }

  function formatGigabytes(bytes: number): string {
    if (!Number.isFinite(bytes) || bytes <= 0) return '0 GB';
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(1)} GB`;
  }

  function formatUptime(sec: number): string {
    if (!Number.isFinite(sec) || sec <= 0) return 'Not reported';
    const days = Math.floor(sec / 86400);
    const hours = Math.floor((sec % 86400) / 3600);
    const mins = Math.floor((sec % 3600) / 60);
    if (days > 0) return `${days}d ${hours}h`;
    if (hours > 0) return `${hours}h ${mins}m`;
    return `${mins}m`;
  }

  function formatCountdown(sec: number): string {
    const m = Math.floor(sec / 60);
    const s = sec % 60;
    return `${m}m ${String(s).padStart(2, '0')}s`;
  }

  function stopLivePolling() {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    if (countdownTimer) {
      clearInterval(countdownTimer);
      countdownTimer = null;
    }
    liveUntil = null;
    remainingSeconds = 0;
  }

  function startLiveTimers(until: Date) {
    stopLivePolling();
    liveUntil = until;
    const updateRemaining = () => {
      if (!liveUntil) {
        stopLivePolling();
        return;
      }
      const left = Math.max(0, Math.ceil((liveUntil.getTime() - Date.now()) / 1000));
      remainingSeconds = left;
      if (left <= 0) {
        stopLivePolling();
      }
    };
    updateRemaining();
    countdownTimer = setInterval(updateRemaining, 1000);
    pollTimer = setInterval(() => {
      void loadMetrics(selectedRange, true);
    }, 5000);
  }

  async function loadMetrics(range: RangeKey, silent = false) {
    if (!silent) {
      loading = true;
      error = '';
    }
    try {
      const res = await ruruApi.getDeviceMetrics(deviceId, range);
      samples = res.samples ?? [];
      if (res.live_until) {
        const exp = new Date(res.live_until);
        if (!Number.isNaN(exp.getTime()) && exp.getTime() > Date.now() && !pollTimer) {
          startLiveTimers(exp);
        }
      }
    } catch (e) {
      if (!silent) {
        error = e instanceof Error ? e.message : 'Could not load performance metrics.';
      }
    } finally {
      if (!silent) {
        loading = false;
      }
    }
  }

  async function handleSelectRange(range: RangeKey) {
    selectedRange = range;
    await loadMetrics(range);
  }

  async function handleToggleLive() {
    liveError = '';
    if (liveUntil && remainingSeconds > 0) {
      stopLivePolling();
      return;
    }
    liveStarting = true;
    try {
      const res = await ruruApi.startDeviceMetricsLive(deviceId, 300);
      selectedRange = '1h';
      const exp = res.live_until ? new Date(res.live_until) : new Date(Date.now() + 5 * 60 * 1000);
      startLiveTimers(exp);
      await loadMetrics('1h', true);
    } catch (e) {
      liveError = e instanceof Error ? e.message : 'Could not start live mode.';
    } finally {
      liveStarting = false;
    }
  }

  let isLiveActive = $derived(liveUntil !== null && remainingSeconds > 0);
  let latest = $derived(samples.length > 0 ? samples[samples.length - 1] : null);
  let timestamps = $derived(samples.map((s) => s.sampled_at));
  let cpuValues = $derived(samples.map((s) => s.cpu_pct));
  let ramValues = $derived(
    samples.map((s) => (s.ram_total_bytes > 0 ? (s.ram_used_bytes * 100) / s.ram_total_bytes : 0))
  );
  let diskReadValues = $derived(samples.map((s) => s.disk_read_bps));
  let diskWriteValues = $derived(samples.map((s) => s.disk_write_bps));
  let netInValues = $derived(samples.map((s) => s.net_in_bps));
  let netOutValues = $derived(samples.map((s) => s.net_out_bps));

  onMount(() => {
    void loadMetrics(selectedRange);
  });

  onDestroy(() => {
    stopLivePolling();
  });
</script>

<section class="perf-panel" aria-label="Device performance metrics for {hostname}">
  <div class="perf-header">
    <div>
      <h3 class="perf-heading">Performance monitoring</h3>
      <p class="perf-sub">
        30 second samples kept for 7 days and 5 minute averages kept for 90 days.
      </p>
    </div>
    <div class="perf-controls">
      <div class="perf-range-group" role="group" aria-label="Metrics time range">
        <button
          type="button"
          class="perf-range-btn"
          aria-pressed={selectedRange === '1h'}
          onclick={() => handleSelectRange('1h')}
        >
          1 hour
        </button>
        <button
          type="button"
          class="perf-range-btn"
          aria-pressed={selectedRange === '24h'}
          onclick={() => handleSelectRange('24h')}
        >
          24 hours
        </button>
        <button
          type="button"
          class="perf-range-btn"
          aria-pressed={selectedRange === '7d'}
          onclick={() => handleSelectRange('7d')}
        >
          7 days
        </button>
      </div>

      <Button
        variant={isLiveActive ? 'danger' : 'primary'}
        size="sm"
        disabled={liveStarting}
        onclick={handleToggleLive}
      >
        {#if liveStarting}
          Starting live...
        {:else if isLiveActive}
          Stop live ({formatCountdown(remainingSeconds)})
        {:else}
          Live
        {/if}
      </Button>
    </div>
  </div>

  {#if isLiveActive}
    <div class="perf-live-banner" role="status">
      <Badge tone="good">Live 5s</Badge>
      <span>Updating every 5 seconds. Automatically stops after 5 minutes ({formatCountdown(remainingSeconds)} remaining).</span>
    </div>
  {/if}

  {#if liveError}
    <p class="perf-error-inline" role="alert">{liveError}</p>
  {/if}

  {#if loading}
    <div class="perf-grid">
      <Skeleton lines={4} label="Loading performance charts" />
      <Skeleton lines={4} label="Loading performance charts" />
    </div>
  {:else if error}
    <LoadError status={null} message={error} onRetry={() => loadMetrics(selectedRange)} />
  {:else}
    {#if latest}
      <div class="perf-summary-strip">
        <div class="perf-stat">
          <span class="perf-stat-label">CPU</span>
          <strong class="perf-stat-value">{latest.cpu_pct.toFixed(1)}%</strong>
        </div>
        <div class="perf-stat">
          <span class="perf-stat-label">Memory</span>
          <strong class="perf-stat-value">
            {latest.ram_total_bytes > 0
              ? `${Math.round((latest.ram_used_bytes * 100) / latest.ram_total_bytes)}%`
              : '0%'}
          </strong>
          <span class="perf-stat-sub">
            {formatGigabytes(latest.ram_used_bytes)} / {formatGigabytes(latest.ram_total_bytes)}
          </span>
        </div>
        <div class="perf-stat">
          <span class="perf-stat-label">Highest disk</span>
          <strong class="perf-stat-value">{latest.disk_used_pct.toFixed(1)}%</strong>
        </div>
        <div class="perf-stat">
          <span class="perf-stat-label">Uptime</span>
          <strong class="perf-stat-value">{formatUptime(latest.uptime_seconds)}</strong>
        </div>
      </div>
    {/if}

    <div class="perf-grid">
      <MetricsChart
        title="CPU usage"
        {timestamps}
        series={[{ label: 'CPU', values: cpuValues, tone: 'accent' }]}
        unit="%"
        minValue={0}
        maxValue={100}
      />
      <MetricsChart
        title="Memory usage"
        {timestamps}
        series={[{ label: 'RAM', values: ramValues, tone: 'info' }]}
        unit="%"
        minValue={0}
        maxValue={100}
      />
      <MetricsChart
        title="Disk I/O"
        {timestamps}
        series={[
          { label: 'Read', values: diskReadValues, tone: 'good' },
          { label: 'Write', values: diskWriteValues, tone: 'warning' },
        ]}
        formatValue={formatBytesPerSec}
      />
      <MetricsChart
        title="Network throughput"
        {timestamps}
        series={[
          { label: 'In', values: netInValues, tone: 'info' },
          { label: 'Out', values: netOutValues, tone: 'accent' },
        ]}
        formatValue={formatBytesPerSec}
      />
    </div>

    {#if latest && ((latest.top_cpu_processes?.length ?? 0) > 0 || (latest.top_mem_processes?.length ?? 0) > 0)}
      <div class="perf-procs-grid">
        <div class="perf-proc-card">
          <h4>Top 5 processes by CPU</h4>
          {#if latest.top_cpu_processes && latest.top_cpu_processes.length > 0}
            <ul class="perf-proc-list">
              {#each latest.top_cpu_processes as proc (proc.pid + '-' + proc.name)}
                <li>
                  <span class="perf-proc-name">{proc.name}</span>
                  <span class="perf-proc-pid">PID {proc.pid}</span>
                </li>
              {/each}
            </ul>
          {:else}
            <p class="perf-proc-empty">No process data in latest sample.</p>
          {/if}
        </div>
        <div class="perf-proc-card">
          <h4>Top 5 processes by memory</h4>
          {#if latest.top_mem_processes && latest.top_mem_processes.length > 0}
            <ul class="perf-proc-list">
              {#each latest.top_mem_processes as proc (proc.pid + '-' + proc.name)}
                <li>
                  <span class="perf-proc-name">{proc.name}</span>
                  <span class="perf-proc-pid">PID {proc.pid}</span>
                </li>
              {/each}
            </ul>
          {:else}
            <p class="perf-proc-empty">No process data in latest sample.</p>
          {/if}
        </div>
      </div>
    {/if}
  {/if}
</section>

<style>
  .perf-panel {
    margin-top: var(--glass-space-5);
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-4);
  }
  .perf-header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: var(--glass-space-3);
  }
  .perf-heading {
    margin: 0;
    font-size: var(--glass-type-lg);
    color: var(--glass-text-primary);
  }
  .perf-sub {
    margin: var(--glass-space-1) 0 0;
    font-size: var(--glass-type-sm);
    color: var(--glass-text-muted);
  }
  .perf-controls {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--glass-space-2);
  }
  .perf-range-group {
    display: inline-flex;
    border: 1px solid var(--glass-border-subtle);
    border-radius: var(--glass-radius-sm);
    overflow: hidden;
  }
  .perf-range-btn {
    background: var(--glass-surface-fill);
    color: var(--glass-text-secondary);
    border: none;
    padding: var(--glass-space-2) var(--glass-space-3);
    font-size: var(--glass-type-sm);
    cursor: pointer;
  }
  .perf-range-btn[aria-pressed='true'] {
    background: var(--glass-surface-fill-active);
    color: var(--glass-text-primary);
    font-weight: var(--glass-weight-semibold);
  }
  .perf-live-banner {
    display: flex;
    align-items: center;
    gap: var(--glass-space-2);
    padding: var(--glass-space-2) var(--glass-space-3);
    border-radius: var(--glass-radius-sm);
    border: 1px solid var(--glass-status-protected-border);
    background: var(--glass-status-protected-bg);
    color: var(--glass-text-primary);
    font-size: var(--glass-type-sm);
  }
  .perf-error-inline {
    margin: 0;
    color: var(--glass-status-danger);
    font-size: var(--glass-type-sm);
  }
  .perf-summary-strip {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
    gap: var(--glass-space-3);
  }
  .perf-stat {
    background: var(--glass-surface-fill);
    border: 1px solid var(--glass-border-subtle);
    border-radius: var(--glass-radius-sm);
    padding: var(--glass-space-3);
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-1);
  }
  .perf-stat-label {
    font-size: var(--glass-type-sm);
    color: var(--glass-text-muted);
  }
  .perf-stat-value {
    font-size: var(--glass-type-xl);
    color: var(--glass-text-primary);
  }
  .perf-stat-sub {
    font-size: var(--glass-type-xs);
    color: var(--glass-text-secondary);
  }
  .perf-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
    gap: var(--glass-space-4);
  }
  .perf-procs-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: var(--glass-space-4);
  }
  .perf-proc-card {
    background: var(--glass-surface-fill);
    border: 1px solid var(--glass-border-subtle);
    border-radius: var(--glass-radius-sm);
    padding: var(--glass-space-4);
  }
  .perf-proc-card h4 {
    margin: 0 0 var(--glass-space-3);
    font-size: var(--glass-type-base);
    color: var(--glass-text-primary);
  }
  .perf-proc-list {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-2);
  }
  .perf-proc-list li {
    display: flex;
    justify-content: space-between;
    align-items: center;
    font-size: var(--glass-type-sm);
    color: var(--glass-text-secondary);
  }
  .perf-proc-name {
    color: var(--glass-text-primary);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    max-width: 75%;
  }
  .perf-proc-pid {
    color: var(--glass-text-muted);
    font-variant-numeric: tabular-nums;
  }
  .perf-proc-empty {
    margin: 0;
    font-size: var(--glass-type-sm);
    color: var(--glass-text-muted);
  }
</style>
