<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import type { Snippet } from 'svelte';
  interface Column { key: string; label: string; sortable?: boolean; }
  interface Props { columns: Column[]; rows: Record<string, string | number>[]; caption: string; empty?: Snippet; cell?: Snippet<[Record<string, string | number>, string]>; onSort?: (key: string) => void; }
  let { columns, rows, caption, empty, cell, onSort }: Props = $props();
</script>
<div class="ui-table-wrap"><table class="ui-table"><caption class="visually-hidden">{caption}</caption><thead><tr>{#each columns as column (column.key)}<th scope="col">{#if column.sortable && onSort}<button type="button" onclick={() => onSort?.(column.key)}>{column.label}<span class="visually-hidden">, sort</span></button>{:else}{column.label}{/if}</th>{/each}</tr></thead>
<tbody>{#if rows.length}{#each rows as row, index (index)}<tr>{#each columns as column (column.key)}<td>{#if cell}{@render cell(row, column.key)}{:else}{row[column.key] ?? ''}{/if}</td>{/each}</tr>{/each}{:else}<tr><td colspan={columns.length}>{#if empty}{@render empty()}{:else}No items to show.{/if}</td></tr>{/if}</tbody></table></div>
