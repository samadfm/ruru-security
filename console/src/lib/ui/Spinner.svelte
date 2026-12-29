<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  type Size = 'sm' | 'md' | 'lg' | 'inline';
  interface Props { size?: Size; label?: string; class?: string; }
  let { size = 'md', label = 'Loading', class: className = '' }: Props = $props();
  const sizeClass = $derived(size === 'md' ? '' : `glass-spinner--${size}`);
</script>

<span class="glass-spinner {sizeClass} {className}" role="status" aria-label={label} aria-hidden="false"></span>
<span class="glass-visually-hidden">{label}</span>