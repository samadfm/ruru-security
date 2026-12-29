<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">let { lines = 1, label = 'Loading' }: { lines?: number; label?: string } = $props();</script>
<div aria-label={label} role="status" class="ui-skeleton-list">{#each Array.from({ length: Math.max(1, lines) }, (_, i) => i) as line (line)}<span class="ui-skeleton" class:ui-skeleton--short={line === lines - 1 && lines > 1}></span>{/each}</div>
