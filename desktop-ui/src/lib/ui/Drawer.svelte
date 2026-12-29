<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import type { Snippet } from 'svelte';
  interface Props { open: boolean; title: string; onclose: () => void; children: Snippet; }
  let { open, title, onclose, children }: Props = $props();
  onMount(() => { const keydown = (event: KeyboardEvent) => { if (event.key === 'Escape' && open) onclose(); }; window.addEventListener('keydown', keydown); return () => window.removeEventListener('keydown', keydown); });
</script>
{#if open}<dialog open class="ui-drawer" aria-modal="true" aria-label={title}><header class="ui-page-header"><h2>{title}</h2><button class="ui-button ui-button--quiet" type="button" aria-label="Close panel" onclick={onclose}>Close</button></header>{@render children()}</dialog>{/if}
