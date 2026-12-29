<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import type { Snippet } from 'svelte';
  interface Props { variant?: 'primary' | 'secondary' | 'quiet' | 'danger'; loading?: boolean; disabled?: boolean; type?: 'button' | 'submit' | 'reset'; children: Snippet; onclick?: (event: MouseEvent) => void; }
  let { variant = 'primary', loading = false, disabled = false, type = 'button', children, onclick }: Props = $props();
</script>
<button class="ui-button ui-button--{variant}" {type} {onclick} disabled={disabled || loading} aria-busy={loading}>
  {#if loading}<span aria-hidden="true">… </span>{/if}{@render children()}
</button>
