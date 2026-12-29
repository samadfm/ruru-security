<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import Drawer from './Drawer.svelte';
  import Button from './Button.svelte';

  export interface HelpContent {
    title: string;
    summary: string;
    howItWorks: string;
    tasks: Array<{ title: string; steps: string[] }>;
    docPath?: string;
  }

  interface Props {
    open: boolean;
    content: HelpContent;
    onclose: () => void;
  }

  let { open, content, onclose }: Props = $props();
</script>

<Drawer {open} title={content.title} {onclose}>
  <div class="help-drawer-body">
    <p>{content.summary}</p>
    <h3>How it works</h3>
    <p>{content.howItWorks}</p>
    {#if content.tasks.length > 0}
      <h3>Common tasks</h3>
      {#each content.tasks as task (task.title)}
        <div class="help-task">
          <h4>{task.title}</h4>
          <ol>
            {#each task.steps as step, idx (`${task.title}-${idx}`)}
              <li>{step}</li>
            {/each}
          </ol>
        </div>
      {/each}
    {/if}
    {#if content.docPath}
      <p class="help-doc-ref">Full guide in repository: <code>{content.docPath}</code></p>
    {/if}
    <div class="help-close">
      <Button variant="secondary" onclick={onclose}>Close help</Button>
    </div>
  </div>
</Drawer>

<style>
  .help-drawer-body {
    display: grid;
    gap: var(--ui-space-3);
    font-size: var(--ui-type-14);
    line-height: 1.5;
  }
  .help-drawer-body h3 {
    margin: var(--ui-space-2) 0 0;
    font-size: var(--ui-type-16);
  }
  .help-drawer-body h4 {
    margin: 0 0 var(--ui-space-1);
    font-size: var(--ui-type-14);
  }
  .help-task ol {
    margin: 0;
    padding-left: 20px;
  }
  .help-doc-ref {
    color: var(--ui-neutral-500);
    font-size: var(--ui-type-12);
  }
  .help-close {
    margin-top: var(--ui-space-3);
  }
  .help-task {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-2);
    margin-top: var(--glass-space-3);
  }
</style>
