<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { encodeQrMatrix } from './qr';

  interface Props {
    readonly value: string;
    readonly label?: string;
  }

  let { value, label = 'Authenticator app QR code' }: Props = $props();

  const matrix = $derived(encodeQrMatrix(value));
  const quiet = 4;
  const viewSize = $derived(matrix ? matrix.size + quiet * 2 : 0);

  const pathData = $derived.by(() => {
    if (!matrix) return '';
    const n = matrix.size;
    const parts: string[] = [];
    for (let r = 0; r < n; r++) {
      for (let c = 0; c < n; c++) {
        if (matrix.modules[r * n + c]) {
          parts.push(`M${c + quiet},${r + quiet}h1v1h-1z`);
        }
      }
    }
    return parts.join('');
  });
</script>

{#if matrix}
  <div class="qr-wrap">
    <svg
      class="qr-svg"
      viewBox={`0 0 ${viewSize} ${viewSize}`}
      role="img"
      aria-label={label}
      shape-rendering="crispEdges"
    >
      <rect x="0" y="0" width={viewSize} height={viewSize} fill="#ffffff" />
      <path d={pathData} fill="#000000" />
    </svg>
  </div>
{/if}
