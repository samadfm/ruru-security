<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { currentToasts, dismissToast } from './toastStore.js';
  const tones = { info: 'info', good: 'good', warning: 'warning', critical: 'critical' } as const;
</script>
<div class="ui-toast-region" aria-live="polite" aria-relevant="additions">
  {#each currentToasts() as toast (toast.id)}<div class="ui-toast" role={toast.tone === 'critical' ? 'alert' : 'status'}><span class="ui-status ui-status--{tones[toast.tone]}">{toast.tone}</span> {toast.message}<button type="button" class="ui-button ui-button--quiet" aria-label="Dismiss notification" onclick={() => dismissToast(toast.id)}>Dismiss</button></div>{/each}
</div>
