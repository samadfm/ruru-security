<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import type { Snippet } from 'svelte';
  interface Props { title: string; detail?: string; action?: Snippet; icon?: Snippet; class?: string; }
  let { title, detail, action, icon, class: className = '' }: Props = $props();
</script>

<section class="glass-empty {className}">
  {#if icon}
    <div class="glass-empty__icon">{@render icon()}</div>
  {:else}
    <div class="glass-empty__icon">
      <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="18" height="18" rx="2"/><path d="M9 12h6M9 16h4"/></svg>
    </div>
  {/if}
  <h2 class="glass-empty__title">{title}</h2>
  {#if detail}<p class="glass-empty__detail">{detail}</p>{/if}
  {#if action}<div class="glass-empty__action">{@render action()}</div>{/if}
</section>