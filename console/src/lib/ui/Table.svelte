<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import type { Snippet } from 'svelte';
  import { Button } from './index';
  interface Column { key: string; label: string; sortable?: boolean; nowrap?: boolean; }
  type RowValue = string | number | boolean | undefined | null;
  interface Props {
    columns: Column[];
    rows: Record<string, RowValue>[];
    caption: string;
    empty?: Snippet;
    cell?: Snippet<[Record<string, RowValue>, string]>;
    onSort?: (key: string) => void;
    class?: string;
  }
  let { columns, rows, caption, empty, cell, onSort, class: className = '' }: Props = $props();
</script>

<div class="glass-table-wrap {className}">
  <table class="glass-table">
    <caption class="glass-visually-hidden">{caption}</caption>
    <thead>
      <tr>
        {#each columns as column (column.key)}
          <th scope="col">
            {#if column.sortable && onSort}
              <Button variant="ghost" size="sm" onclick={() => onSort?.(column.key)}>
                {column.label}
                <span class="glass-visually-hidden">, sort</span>
              </Button>
            {:else}
              {column.label}
            {/if}
          </th>
        {/each}
      </tr>
    </thead>
    <tbody>
      {#if rows.length}
        {#each rows as row, index (index)}
          <tr>
            {#each columns as column (column.key)}
              <td class={column.nowrap ? 'nowrap' : ''}>
                {#if cell}
                  {@render cell(row, column.key)}
                {:else}
                  {row[column.key] ?? ''}
                {/if}
              </td>
            {/each}
          </tr>
        {/each}
      {:else}
        <tr>
          <td colspan={columns.length}>
            {#if empty}
              {@render empty()}
            {:else}
              No items to show.
            {/if}
          </td>
        </tr>
      {/if}
    </tbody>
  </table>
</div>