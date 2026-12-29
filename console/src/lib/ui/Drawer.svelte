<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import type { Snippet } from 'svelte';
  import { Button } from './index';
  interface Props { open: boolean; title: string; onclose: () => void; children: Snippet; }
  let { open, title, onclose, children }: Props = $props();
  onMount(() => { const keydown = (event: KeyboardEvent) => { if (event.key === 'Escape' && open) onclose(); }; window.addEventListener('keydown', keydown); return () => window.removeEventListener('keydown', keydown); });
</script>
{#if open}<button type="button" class="ui-drawer-backdrop" aria-label="Close panel" tabindex="-1" onclick={onclose}></button><dialog open class="ui-drawer" aria-modal="true" aria-label={title}><header class="ui-page-header"><h2>{title}</h2><Button variant="ghost" size="sm" ariaLabel="Close panel" onclick={onclose}>Close</Button></header><div class="ui-drawer-content">{@render children()}</div></dialog>{/if}

<style>
  .ui-drawer-backdrop {
    position: fixed;
    inset: 0;
    z-index: 1000;
    border: 0;
    padding: 0;
    background: var(--glass-surface-fill-dense);
    opacity: 0.55;
    cursor: default;
  }
  .ui-drawer-content {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 0 var(--glass-space-6) var(--glass-space-6);
  }
  .ui-drawer {
    position: fixed;
    top: 0;
    right: 0;
    bottom: 0;
    left: auto;
    margin: 0;
    z-index: 1001;
    color: var(--glass-text-primary);
    width: min(480px, 100vw);
    height: 100vh;
    max-height: 100vh;
    background: var(--glass-surface-fill-dense);
    backdrop-filter: blur(var(--glass-blur-strong)) saturate(var(--glass-saturate));
    -webkit-backdrop-filter: blur(var(--glass-blur-strong)) saturate(var(--glass-saturate));
    border: 1px solid transparent;
    background-image: var(--glass-border-strong);
    background-origin: border-box;
    box-shadow: var(--glass-shadow-lg);
    display: flex;
    flex-direction: column;
  }
  .ui-drawer header {
    padding: var(--glass-space-6);
    border-bottom: 1px solid var(--glass-border-subtle);
    margin-bottom: var(--glass-space-4);
    flex-shrink: 0;
  }
  .ui-page-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: var(--glass-space-4);
    padding: var(--glass-space-4) var(--glass-space-6);
    color: var(--glass-text-primary);
  }
</style>
