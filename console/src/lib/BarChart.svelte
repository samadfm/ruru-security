<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  export interface ChartDatum {
    readonly label: string;
    readonly value: number;
    readonly max?: number;
    readonly tone?: 'ok' | 'warn' | 'danger' | 'neutral';
  }

  interface Props {
    title: string;
    unit?: string;
    items: readonly ChartDatum[];
  }

  let { title, unit = '', items }: Props = $props();
  let viewMode = $state<'chart' | 'table'>('chart');

  const maxValue = $derived.by(() => {
    let highest = 1;
    for (const item of items) {
      const candidate = item.max ?? item.value;
      if (candidate > highest) {
        highest = candidate;
      }
    }
    return highest;
  });

  function barClass(tone?: ChartDatum['tone']): string {
    switch (tone) {
      case 'ok':
        return 'chart-bar-ok';
      case 'warn':
        return 'chart-bar-warn';
      case 'danger':
        return 'chart-bar-danger';
      default:
        return 'chart-bar-neutral';
    }
  }
</script>

<article class="card">
  <div class="alert-header">
    <h2>{title}</h2>
    <div class="glass-tabs mode-toggle" role="tablist" aria-label={`Display mode for ${title}`}>
      <button
        type="button"
        class="glass-tabs__btn"
        role="tab"
        aria-selected={viewMode === 'chart'}
        tabindex={viewMode === 'chart' ? 0 : -1}
        onclick={() => {
          viewMode = 'chart';
        }}
      >
        Chart
      </button>
      <button
        type="button"
        class="glass-tabs__btn"
        role="tab"
        aria-selected={viewMode === 'table'}
        tabindex={viewMode === 'table' ? 0 : -1}
        onclick={() => {
          viewMode = 'table';
        }}
      >
        Table
      </button>
    </div>
  </div>

  {#if items.length === 0}
    <div class="notice">No data available yet.</div>
  {:else if viewMode === 'chart'}
    <svg
      class="bar-chart-svg"
      role="img"
      aria-label={`${title} bar chart`}
      viewBox={`0 0 480 ${Math.max(48, items.length * 38 + 12)}`}
    >
      {#each items as item, idx (item.label)}
        {@const pct = Math.max(0, Math.min(1, item.value / (item.max ?? maxValue)))}
        {@const barWidth = item.value > 0 ? Math.max(6, Math.round(214 * pct)) : 0}
        {@const y = idx * 38 + 8}
        <text x="4" y={y + 15} class="chart-label">{item.label}</text>
        <rect x="176" y={y + 2} width="214" height="18" rx="5" class="chart-track" />
        {#if barWidth > 0}
          <rect
            x="176"
            y={y + 2}
            width={barWidth}
            height="18"
            rx="5"
            class={barClass(item.tone)}
          />
        {/if}
        <text x="402" y={y + 15} class="chart-value">
          {item.value}{unit}
        </text>
      {/each}
    </svg>
    <div class="chart-legend" aria-label="Chart scale">
      <span class="chart-legend-item">Scale max: {maxValue}{unit}</span>
    </div>
  {:else}
    <table class="data-table">
      <thead>
        <tr>
          <th>Item</th>
          <th>Value</th>
        </tr>
      </thead>
      <tbody>
        {#each items as item (item.label)}
          <tr>
            <td>{item.label}</td>
            <td>{item.value}{unit}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}
</article>
