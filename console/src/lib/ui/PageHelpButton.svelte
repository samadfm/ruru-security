<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { Button } from './index';
  import Drawer from './Drawer.svelte';

  export interface PageHelp {
    title: string;
    what: string;
    how: string;
    tasks: string[];
    learnMore?: { label: string; href: string };
  }

  let { help }: { help: PageHelp } = $props();
  let open = $state(false);
</script>

<Button variant="ghost" size="sm" ariaLabel={`Help for ${help.title}`} onclick={() => (open = true)}>Help</Button>
<Drawer {open} title={`${help.title} help`} onclose={() => (open = false)}>
  <div class="help-content">
    <section><h3>What this page does</h3><p>{help.what}</p></section>
    <section><h3>How it works</h3><p>{help.how}</p></section>
    <section><h3>Common tasks</h3><ol>{#each help.tasks as task, index (`${help.title}-${index}`)}<li>{task}</li>{/each}</ol></section>
    {#if help.learnMore}
      <a href={help.learnMore.href}>{help.learnMore.label}</a>
    {/if}
  </div>
</Drawer>

<style>
  .help-content { display: grid; gap: var(--ui-space-4); margin-top: var(--ui-space-5); color: var(--ui-neutral-800); line-height: 1.55; }
  .help-content h3 { margin: 0 0 var(--ui-space-2); color: var(--ui-neutral-900); font-size: var(--ui-type-16); }
  .help-content p, .help-content ol { margin: 0; }
  .help-content ol { padding-inline-start: 22px; }
  .help-content a { color: var(--ui-accent); }
</style>
