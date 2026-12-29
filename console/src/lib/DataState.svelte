<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { Button } from './ui/index';

  interface Props {
    state: 'loading' | 'error' | 'empty';
    title: string;
    detail: string;
    retry?: () => void;
  }

  let { state, title, detail, retry }: Props = $props();
</script>

<div class="notice" class:notice-warn={state === 'error'} role={state === 'error' ? 'alert' : 'status'} aria-live={state === 'error' ? 'assertive' : 'polite'}>
  <strong>{title}</strong>
  <span>{detail}</span>
  {#if state === 'error' && retry}
    <Button variant="secondary" size="sm" onclick={retry}>Try again</Button>
  {/if}
</div>
