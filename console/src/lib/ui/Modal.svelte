<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { tick } from 'svelte';
  import type { Snippet } from 'svelte';
  interface Props { open: boolean; title: string; onclose: () => void; children: Snippet; class?: string; }
  let { open, title, onclose, children, class: className = '' }: Props = $props();
  let dialog = $state<HTMLDialogElement>();

  function getFocusable(): HTMLElement[] {
    if (!dialog) return [];
    return [...dialog.querySelectorAll<HTMLElement>(
      'button:not(:disabled), a[href], input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])'
    )];
  }

  $effect(() => {
    if (!open || !dialog) return;
    void tick().then(() => getFocusable()[0]?.focus());
  });

  onMount(() => {
    const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    let keydownHandler: ((event: KeyboardEvent) => void) | null = null;

    function setup() {
      if (!dialog || !open) return;
      keydownHandler = (event: KeyboardEvent) => {
        if (!open || !dialog) return;
        if (event.key === 'Escape') { event.preventDefault(); onclose(); return; }
        if (event.key !== 'Tab') return;
        const items = getFocusable();
        if (!items.length) { event.preventDefault(); dialog.focus(); return; }
        const first = items[0], last = items.at(-1);
        if (!first || !last) return;
        if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
        else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
      };
      window.addEventListener('keydown', keydownHandler);
      getFocusable()[0]?.focus();
    }

    function teardown() {
      if (keydownHandler) {
        window.removeEventListener('keydown', keydownHandler);
        keydownHandler = null;
      }
      previous?.focus();
    }

    setup();
    return () => { teardown(); };
  });
</script>

{#if open}
  <div class="glass-modal-overlay" role="presentation" onclick={(event) => { if (event.target === event.currentTarget) onclose(); }}>
    <dialog open class="glass-modal {className}" aria-modal="true" aria-label={title} bind:this={dialog}>
      <header class="glass-modal__header">
        <h2 class="glass-modal__title">{title}</h2>
        <button class="glass-modal__close" type="button" aria-label="Close dialog" onclick={onclose}>
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
        </button>
      </header>
      {@render children()}
    </dialog>
  </div>
{/if}