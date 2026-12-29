<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { currentToasts, dismissToast } from './toastStore.svelte';
  const tones = { info: 'info', good: 'protected', warning: 'warning', critical: 'danger' } as const;
</script>

<div class="glass-toast-region" aria-live="polite" aria-relevant="additions">
  {#each currentToasts() as toast (toast.id)}
    <div class="glass-toast glass-toast--{tones[toast.tone]}" role={toast.tone === 'critical' ? 'alert' : 'status'}>
      <span class="glass-toast__icon" aria-hidden="true">
        {#if toast.tone === 'good'}
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>
        {:else if toast.tone === 'warning'}
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
        {:else if toast.tone === 'critical'}
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>
        {:else}
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
        {/if}
      </span>
      <div class="glass-toast__content">
        <p class="glass-toast__message">{toast.message}</p>
      </div>
      <button type="button" class="glass-toast__dismiss" aria-label="Dismiss notification" onclick={() => dismissToast(toast.id)}>
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button>
    </div>
  {/each}
</div>