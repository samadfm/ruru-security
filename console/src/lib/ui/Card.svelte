<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import type { Snippet } from 'svelte';
  interface Props {
    children: Snippet;
    heading?: string;
    subheading?: string;
    dense?: boolean;
    interactive?: boolean;
    class?: string;
    style?: string;
  }
  let { children, heading, subheading, dense = false, interactive = false, class: className = '', style = '' }: Props = $props();
</script>

<section class="glass-card {dense ? 'glass-card--dense' : ''} {interactive ? 'glass-card--interactive' : ''} {className}" style={style}>
  {#if heading || subheading}
    <header class="glass-card__header">
      {#if heading}
        <h2 class="glass-card__heading">{heading}</h2>
      {/if}
      {#if subheading}
        <p class="glass-card__subheading">{subheading}</p>
      {/if}
    </header>
  {/if}
  <div class="glass-card__content">
    {@render children()}
  </div>
</section>

<style>
  .glass-card__header {
    margin-bottom: var(--glass-space-4);
  }
  .glass-card__content {
    min-height: 0;
  }
</style>