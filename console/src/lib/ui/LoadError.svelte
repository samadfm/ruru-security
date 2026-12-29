<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import Button from './Button.svelte';
  interface Props {
    status: number | null;
    message: string;
    onRetry: () => void;
    retryLabel?: string;
  }
  let { status, message, onRetry, retryLabel = 'Retry' }: Props = $props();

  function statusText(): string {
    if (status === null) return message;
    return `${status} ${message}`;
  }
</script>

<section class="glass-load-error" role="alert" aria-live="polite">
  <div class="glass-load-error__icon" aria-hidden="true">
    <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 8v4M12 16h.01"/></svg>
  </div>
  <h2 class="glass-load-error__title">Could not load</h2>
  <p class="glass-load-error__detail">{statusText()}</p>
  <div class="glass-load-error__action">
    <Button variant="secondary" onclick={onRetry}>{retryLabel}</Button>
  </div>
</section>

<style>
  .glass-load-error {
    display: flex;
    flex-direction: column;
    align-items: center;
    text-align: center;
    gap: var(--glass-space-3);
    padding: var(--glass-space-6) var(--glass-space-4);
    border-radius: var(--glass-radius-md);
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    background: var(--glass-surface-fill);
    backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    -webkit-backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
  }
  .glass-load-error__icon {
    color: var(--glass-status-danger);
  }
  .glass-load-error__title {
    margin: 0;
    font-size: var(--glass-type-md);
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-primary);
  }
  .glass-load-error__detail {
    margin: 0;
    font-size: var(--glass-type-sm);
    color: var(--glass-text-secondary);
    line-height: 1.5;
  }
  .glass-load-error__action {
    display: flex;
    justify-content: center;
    width: 100%;
  }
</style>
