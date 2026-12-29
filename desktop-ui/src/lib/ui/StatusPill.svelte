<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">import type { Snippet } from 'svelte'; let { tone = 'info', children }: { tone?: 'good' | 'warning' | 'critical' | 'info'; children: Snippet } = $props();</script>
<span class="ui-status ui-status--{tone}"><span aria-hidden="true">&#9679; </span>{@render children()}</span>
