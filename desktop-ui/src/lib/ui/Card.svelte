<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">import type { Snippet } from 'svelte'; let { children, heading }: { children: Snippet; heading?: string } = $props();</script>
<section class="ui-card">{#if heading}<h2>{heading}</h2>{/if}{@render children()}</section>
