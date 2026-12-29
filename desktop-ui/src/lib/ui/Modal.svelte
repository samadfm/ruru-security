<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { tick } from 'svelte';
  import type { Snippet } from 'svelte';
  interface Props { open: boolean; title: string; onclose: () => void; children: Snippet; }
  let { open, title, onclose, children }: Props = $props();
  let dialog = $state<HTMLDialogElement>();
  $effect(() => {
    if (open) void tick().then(() => dialog?.querySelector<HTMLElement>('button:not(:disabled), a[href], input:not(:disabled), select:not(:disabled), textarea:not(:disabled)')?.focus());
  });
  onMount(() => {
    const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const focusable = () => [...dialog!.querySelectorAll<HTMLElement>('button:not(:disabled), a[href], input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])')];
    const keydown = (event: KeyboardEvent) => {
      if (!open || !dialog) return;
      if (event.key === 'Escape') { event.preventDefault(); onclose(); return; }
      if (event.key !== 'Tab') return;
      const items = focusable(); if (!items.length) { event.preventDefault(); dialog!.focus(); return; }
      const first = items[0], last = items.at(-1); if (!first || !last) return;
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
    };
    window.addEventListener('keydown', keydown); (focusable()[0] ?? dialog)?.focus();
    return () => { window.removeEventListener('keydown', keydown); previous?.focus(); };
  });
</script>
{#if open}<div class="ui-overlay" role="presentation" onclick={(event) => { if (event.target === event.currentTarget) onclose(); }}><dialog open class="ui-modal" aria-modal="true" aria-label={title} bind:this={dialog}><header class="ui-page-header"><h2>{title}</h2><button class="ui-button ui-button--quiet" type="button" aria-label="Close dialog" onclick={onclose}>Close</button></header>{@render children()}</dialog></div>{/if}
