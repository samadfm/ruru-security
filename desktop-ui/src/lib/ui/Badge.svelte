<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">import type { Snippet } from 'svelte'; let { children }: { children: Snippet } = $props();</script>
<span class="ui-badge">{@render children()}</span>
