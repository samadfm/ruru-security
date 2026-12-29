<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import type { Snippet } from 'svelte';
  import PageHelpButton, { type PageHelp } from './PageHelpButton.svelte';
  let { title, detail, actions, help }: { title: string; detail?: string; actions?: Snippet; help?: PageHelp } = $props();
</script>
<header class="ui-page-header"><div><h1>{title}</h1>{#if detail}<p>{detail}</p>{/if}</div><div class="ui-page-header__actions">{#if actions}{@render actions()}{/if}{#if help}<PageHelpButton {help} />{/if}</div></header>
<style>.ui-page-header { display: flex; justify-content: space-between; align-items: center; gap: var(--glass-space-4); padding: var(--glass-space-4) var(--glass-space-6); color: var(--glass-text-primary); } .ui-page-header__actions { display: flex; align-items: center; gap: var(--ui-space-2); }</style>
