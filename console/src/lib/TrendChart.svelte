<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import type { ApiScoreHistoryPoint } from './api';

  interface Props {
    title: string;
    points: ApiScoreHistoryPoint[];
    fallbackScore?: number;
  }

  let { title, points, fallbackScore = 0 }: Props = $props();

  const width = 520;
  const height = 160;
  const padL = 36;
  const padR = 16;
  const padT = 16;
  const padB = 28;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const series = $derived.by(() => {
    if (points.length >= 2) {
      return points;
    }
    if (points.length === 1 && points[0]) {
      return [points[0], points[0]];
    }
    if (fallbackScore > 0) {
      const nowIso = new Date().toISOString();
      return [
        { recorded_at: nowIso, average_score: fallbackScore, device_count: 1 },
        { recorded_at: nowIso, average_score: fallbackScore, device_count: 1 },
      ];
    }
    return [];
  });

  const coords = $derived.by(() => {
    if (series.length < 2) return [];
    return series.map((pt, idx) => {
      const x = padL + (idx / (series.length - 1)) * plotW;
      const clamped = Math.max(0, Math.min(100, pt.average_score));
      const y = padT + plotH - (clamped / 100) * plotH;
      return { x, y, score: clamped, ts: pt.recorded_at };
    });
  });

  const linePath = $derived.by(() => {
    if (coords.length < 2) return '';
    return coords.map((c, i) => `${i === 0 ? 'M' : 'L'} ${c.x.toFixed(1)} ${c.y.toFixed(1)}`).join(' ');
  });

  const areaPath = $derived.by(() => {
    if (coords.length < 2) return '';
    const first = coords[0];
    const last = coords[coords.length - 1];
    if (!first || !last) return '';
    const baseY = (padT + plotH).toFixed(1);
    return `${linePath} L ${last.x.toFixed(1)} ${baseY} L ${first.x.toFixed(1)} ${baseY} Z`;
  });

  function shortTime(iso: string): string {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '';
    return `${d.getMonth() + 1}/${d.getDate()} ${String(d.getHours()).padStart(2, '0')}:00`;
  }
</script>

<article class="card">
  <h3>{title}</h3>
  {#if coords.length < 2}
    <div class="notice">Waiting for posture score snapshots to plot trend line.</div>
  {:else}
    <svg
      viewBox={`0 0 ${width} ${height}`}
      class="bar-chart-svg"
      role="img"
      aria-label={title}
    >
      {#each [0, 50, 100] as tick (tick)}
        {@const y = padT + plotH - (tick / 100) * plotH}
        <line x1={padL} y1={y} x2={padL + plotW} y2={y} class="trend-grid" />
        <text x={padL - 8} y={y + 4} text-anchor="end" class="chart-tick">{tick}</text>
      {/each}

      <path d={areaPath} class="trend-area" />
      <path d={linePath} class="trend-line" />

      {#each coords as pt, idx (idx)}
        <circle cx={pt.x} cy={pt.y} r="3.5" class="trend-dot">
          <title>{shortTime(pt.ts)}: {pt.score}/100</title>
        </circle>
      {/each}

      {#if coords[0] && coords[coords.length - 1]}
        <text x={padL} y={height - 6} class="chart-tick">{shortTime(coords[0].ts)}</text>
        <text x={padL + plotW} y={height - 6} text-anchor="end" class="chart-tick">
          {shortTime(coords[coords.length - 1]!.ts)}
        </text>
      {/if}
    </svg>
    <div class="chart-legend" aria-label="Trend legend">
      <span class="chart-legend-item">
        <span class="chart-legend-swatch chart-swatch-line" aria-hidden="true"></span>
        Fleet posture score (latest: {coords[coords.length - 1]?.score ?? fallbackScore}/100)
      </span>
    </div>
  {/if}
</article>
