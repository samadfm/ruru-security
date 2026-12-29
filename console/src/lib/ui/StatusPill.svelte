<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import type { Snippet } from 'svelte';
  type Tone = 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good';
  interface Props { children: Snippet; tone?: Tone; class?: string; }
  let { children, tone = 'info', class: className = '' }: Props = $props();
  const toneMap: Record<Tone, 'protected' | 'warning' | 'danger' | 'info'> = {
    protected: 'protected',
    warning: 'warning',
    danger: 'danger',
    critical: 'danger',
    info: 'info',
    good: 'protected',
  };
  const toneClass = $derived(`glass-status--${toneMap[tone]}`);
</script>

<span class="glass-status {toneClass} {className}"><span aria-hidden="true">● </span>{@render children()}</span>