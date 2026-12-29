<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import type { Snippet } from 'svelte';
  type Tone = 'protected' | 'warning' | 'danger' | 'info' | 'default' | 'good' | 'critical';
  interface Props { children: Snippet; tone?: Tone; class?: string; }
  let { children, tone = 'default', class: className = '' }: Props = $props();
  const toneMap: Record<Tone, string> = {
    protected: 'protected',
    warning: 'warning',
    danger: 'danger',
    critical: 'danger',
    info: 'info',
    good: 'protected',
    default: '',
  };
  const toneClass = $derived(tone !== 'default' ? `glass-badge--${toneMap[tone]}` : '');
</script>

<span class="glass-badge {toneClass} {className}">{@render children()}</span>