<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">import type { Snippet } from 'svelte'; let { title, detail, action }: { title: string; detail?: string; action?: Snippet } = $props();</script>
<section class="ui-empty"><h2>{title}</h2>{#if detail}<p>{detail}</p>{/if}{#if action}{@render action()}{/if}</section>
