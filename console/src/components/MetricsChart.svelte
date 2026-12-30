<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  export interface ChartSeries {
    label: string;
    values: number[];
    tone?: 'accent' | 'info' | 'warning' | 'danger' | 'good';
  }

  interface Props {
    title: string;
    timestamps: string[];
    series: ChartSeries[];
    unit?: string;
    minValue?: number;
    maxValue?: number;
    formatValue?: (v: number) => string;
    emptyMessage?: string;
  }

  let {
    title,
    timestamps = [],
    series = [],
    unit = '',
    minValue = 0,
    maxValue,
    formatValue,
    emptyMessage = 'No samples collected in this time range yet.',
  }: Props = $props();

  const width = 460;
  const height = 156;
  const padLeft = 44;
  const padRight = 12;
  const padTop = 12;
  const padBottom = 26;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;

  function toneVar(tone: ChartSeries['tone']): string {
    switch (tone) {
      case 'info':
        return 'var(--glass-status-info)';
      case 'warning':
        return 'var(--glass-status-warning)';
      case 'danger':
        return 'var(--glass-status-danger)';
      case 'good':
        return 'var(--glass-status-protected)';
      default:
        return 'var(--ui-accent)';
    }
  }

  function defaultFormat(v: number): string {
    if (formatValue) return formatValue(v);
    if (unit === '%') return `${Math.round(v)}%`;
    return `${Math.round(v)}${unit ? ' ' + unit : ''}`;
  }

  function shortTime(iso: string): string {
    if (!iso) return '';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '';
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }

  let pointCount = $derived(timestamps.length);

  let computedMax = $derived.by(() => {
    if (typeof maxValue === 'number' && maxValue > minValue) {
      return maxValue;
    }
    let hi = minValue;
    for (const s of series) {
      for (const v of s.values) {
        if (Number.isFinite(v) && v > hi) hi = v;
      }
    }
    if (hi <= minValue) return minValue + 100;
    return hi * 1.15;
  });

  function buildPolyline(values: number[]): string {
    if (values.length === 0) return '';
    const span = Math.max(computedMax - minValue, 1);
    const n = values.length;
    return values
      .map((raw, i) => {
        const v = Number.isFinite(raw) ? raw : minValue;
        const x = n === 1 ? padLeft + plotW / 2 : padLeft + (i / (n - 1)) * plotW;
        const ratio = Math.max(0, Math.min(1, (v - minValue) / span));
        const y = padTop + plotH - ratio * plotH;
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');
  }

  function buildArea(values: number[]): string {
    if (values.length < 2) return '';
    const poly = buildPolyline(values);
    const bottomY = (padTop + plotH).toFixed(1);
    const firstX = padLeft.toFixed(1);
    const lastX = (padLeft + plotW).toFixed(1);
    return `${firstX},${bottomY} ${poly} ${lastX},${bottomY}`;
  }

  let midValue = $derived((minValue + computedMax) / 2);
  let firstTime = $derived(pointCount > 0 ? shortTime(timestamps[0] ?? '') : '');
  let lastTime = $derived(pointCount > 0 ? shortTime(timestamps[pointCount - 1] ?? '') : '');
</script>

<div class="metric-chart-card">
  <div class="metric-chart-header">
    <h4 class="metric-chart-title">{title}</h4>
    <div class="metric-chart-legend" aria-label="{title} legend">
      {#each series as s (s.label)}
        {@const latestVal = s.values.length > 0 ? s.values[s.values.length - 1] : undefined}
        <span class="metric-legend-item">
          <span class="metric-legend-dot" style="background: {toneVar(s.tone)};"></span>
          <span>{s.label}</span>
          {#if latestVal !== undefined}
            <strong>{defaultFormat(latestVal)}</strong>
          {/if}
        </span>
      {/each}
    </div>
  </div>

  {#if pointCount === 0}
    <p class="metric-chart-empty">{emptyMessage}</p>
  {:else}
    <svg
      class="metric-chart-svg"
      viewBox="0 0 {width} {height}"
      role="img"
      aria-label="{title} chart with {pointCount} samples"
    >
      <!-- Horizontal grid lines -->
      <line x1={padLeft} y1={padTop} x2={padLeft + plotW} y2={padTop} class="metric-grid-line" />
      <line
        x1={padLeft}
        y1={padTop + plotH / 2}
        x2={padLeft + plotW}
        y2={padTop + plotH / 2}
        class="metric-grid-line"
      />
      <line
        x1={padLeft}
        y1={padTop + plotH}
        x2={padLeft + plotW}
        y2={padTop + plotH}
        class="metric-grid-line"
      />

      <!-- Y-axis labels -->
      <text x={padLeft - 6} y={padTop + 4} text-anchor="end" class="metric-axis-label">
        {defaultFormat(computedMax)}
      </text>
      <text x={padLeft - 6} y={padTop + plotH / 2 + 4} text-anchor="end" class="metric-axis-label">
        {defaultFormat(midValue)}
      </text>
      <text x={padLeft - 6} y={padTop + plotH + 4} text-anchor="end" class="metric-axis-label">
        {defaultFormat(minValue)}
      </text>

      <!-- Series lines -->
      {#each series as s, idx (s.label)}
        {#if idx === 0 && s.values.length >= 2}
          <polygon
            points={buildArea(s.values)}
            fill={toneVar(s.tone)}
            opacity="0.14"
          />
        {/if}
        {#if s.values.length >= 2}
          <polyline
            points={buildPolyline(s.values)}
            fill="none"
            stroke={toneVar(s.tone)}
            stroke-width="2"
            stroke-linejoin="round"
            stroke-linecap="round"
          />
        {:else if s.values.length === 1}
          {@const singleVal = s.values[0] ?? minValue}
          {@const span = Math.max(computedMax - minValue, 1)}
          {@const ratio = Math.max(0, Math.min(1, (singleVal - minValue) / span))}
          <circle
            cx={padLeft + plotW / 2}
            cy={padTop + plotH - ratio * plotH}
            r="4"
            fill={toneVar(s.tone)}
          />
        {/if}
      {/each}

      <!-- X-axis labels -->
      {#if firstTime}
        <text x={padLeft} y={height - 6} text-anchor="start" class="metric-axis-label">
          {firstTime}
        </text>
      {/if}
      {#if lastTime && lastTime !== firstTime}
        <text x={padLeft + plotW} y={height - 6} text-anchor="end" class="metric-axis-label">
          {lastTime}
        </text>
      {/if}
    </svg>
  {/if}
</div>

<style>
  .metric-chart-card {
    background: var(--glass-surface-fill);
    border: 1px solid var(--glass-border-subtle);
    border-radius: var(--glass-radius-sm);
    padding: var(--glass-space-4);
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-3);
  }
  .metric-chart-header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: var(--glass-space-2);
  }
  .metric-chart-title {
    margin: 0;
    font-size: var(--glass-type-base);
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-primary);
  }
  .metric-chart-legend {
    display: flex;
    flex-wrap: wrap;
    gap: var(--glass-space-3);
    font-size: var(--glass-type-sm);
    color: var(--glass-text-secondary);
  }
  .metric-legend-item {
    display: inline-flex;
    align-items: center;
    gap: var(--glass-space-1);
  }
  .metric-legend-dot {
    width: 8px;
    height: 8px;
    border-radius: var(--glass-radius-full);
    display: inline-block;
  }
  .metric-chart-svg {
    width: 100%;
    height: auto;
    display: block;
  }
  .metric-grid-line {
    stroke: var(--glass-border-subtle);
    stroke-width: 1;
  }
  .metric-axis-label {
    fill: var(--glass-text-muted);
    font-size: 10px;
  }
  .metric-chart-empty {
    margin: var(--glass-space-4) 0;
    font-size: var(--glass-type-sm);
    color: var(--glass-text-muted);
    text-align: center;
  }
</style>
