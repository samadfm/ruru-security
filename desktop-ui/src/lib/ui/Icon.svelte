<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  type IconName = 'overview' | 'scan' | 'update';

  const icons: Record<IconName, string> = {
    overview: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>',
    scan: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>',
    update: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 19v-7"/><path d="M5 12l7-7 7 7"/><path d="M19 12H5"/></svg>',
  };

  const { name } = $props();
  const iconName = name as IconName;
</script>

<!-- nosemgrep: ruru-svelte-unsafe-html - rendering trusted static SVG icons from constant map -->
{@html icons[iconName]}
