<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import {
    assertFreshEnvelope,
    ruruApi,
    type ApiCreateSignedCommandResponse,
    type ApiSignedCommand,
  } from '../lib/api';

  interface Props {
    clientId: string;
    action: string;
    actionLabel: string;
    targetIds: string[];
    targetNames: string[];
    onClose: () => void;
    onCompleted?: () => void;
    params?: Record<string, unknown>;
  }

  let {
    clientId,
    action,
    actionLabel,
    targetIds,
    targetNames,
    onClose,
    onCompleted,
    params = {},
  }: Props = $props();

  let creating = $state(false);
  let signing = $state(false);
  let errMsg = $state('');
  let created = $state<ApiCreateSignedCommandResponse | null>(null);
  let signedCmd = $state<ApiSignedCommand | null>(null);

  async function prepareAndSign(): Promise<void> {
    errMsg = '';
    try {
      let current = created;
      if (!current) {
        creating = true;
        current = await ruruApi.createSignedCommand(clientId, {
          targets: targetIds,
          action,
          params,
        });
        created = current;
        creating = false;
        // A command made just now must carry a recent issue time, or it will not be signed.
        assertFreshEnvelope(current);
      }
      signing = true;
      signedCmd = await ruruApi.signCommandWithPasskey(
        clientId,
        current.command.command_id,
        current.challenge_b64url,
        current.command.envelope
      );
      if (onCompleted) {
        onCompleted();
      }
    } catch (e) {
      errMsg = e instanceof Error ? e.message : 'Could not sign command.';
    } finally {
      creating = false;
      signing = false;
    }
  }
</script>

<div class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="signed-cmd-title">
  <div class="modal-card">
    <div class="modal-header">
      <h2 id="signed-cmd-title">Approve signed fix: {actionLabel}</h2>
      <button type="button" class="btn btn-secondary" onclick={onClose}>Close</button>
    </div>

    <p class="muted">
      Your browser passkey signs the exact command below. The agent verifies your passkey signature
      locally before making any change.
    </p>

    <dl class="detail-grid">
      <dt>Action</dt>
      <dd><code>{action}</code></dd>
      <dt>Target computers ({targetIds.length})</dt>
      <dd>
        <ul>
          {#each targetNames as name, idx (`${targetIds[idx] ?? idx}`)}
            <li>{name} (<code>{targetIds[idx]}</code>)</li>
          {/each}
        </ul>
      </dd>
      {#if created}
        <dt>Command ID</dt>
        <dd><code>{created.command.command_id}</code></dd>
        <dt>Expires at</dt>
        <dd>{new Date(created.command.expires_at).toLocaleString()}</dd>
        <dt>Required signatures</dt>
        <dd>{created.command.required_signatures}</dd>
      {/if}
    </dl>

    {#if created}
      <details>
        <summary>Exact canonical payload being signed</summary>
        <pre class="canonical-box">{created.canonical_payload}</pre>
      </details>
    {/if}

    {#if errMsg}
      <div class="banner banner-error" role="alert">{errMsg}</div>
    {/if}

    {#if signedCmd}
      <div class="banner banner-success" role="status">
        Command signed and queued ({signedCmd.status}). The computer will apply it on its next
        check-in and refresh its health score automatically.
      </div>
    {:else}
      <div class="action-row">
        <button
          type="button"
          class="btn btn-primary"
          disabled={creating || signing || targetIds.length === 0}
          onclick={prepareAndSign}
        >
          {#if creating}
            Preparing command...
          {:else if signing}
            Waiting for passkey...
          {:else}
            Approve with passkey
          {/if}
        </button>
      </div>
    {/if}
  </div>
</div>

<style>
  .modal-backdrop {
    position: fixed;
    inset: 0;
    background: rgba(15, 23, 42, 0.55);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 20px;
    z-index: 1000;
  }
  .modal-card {
    width: min(640px, 100%);
    max-height: 90vh;
    overflow-y: auto;
    background: var(--surface, #ffffff);
    border: 1px solid var(--border, #d8dee6);
    border-radius: 12px;
    padding: 20px;
  }
  .modal-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 12px;
  }
  .canonical-box {
    font-size: 0.8rem;
    padding: 10px;
    border-radius: 8px;
    background: var(--surface-subtle, #f6f8fa);
    overflow-x: auto;
    white-space: pre-wrap;
    word-break: break-all;
  }
  .banner {
    padding: var(--glass-space-3) var(--glass-space-4);
    margin-top: var(--glass-space-3);
    border-radius: var(--glass-radius-sm);
    font-size: var(--glass-type-sm);
    line-height: 1.5;
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    background: var(--glass-surface-fill);
    color: var(--glass-text-primary);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm);
  }
  .banner-error {
    border-color: var(--glass-status-danger-border);
    background: var(--glass-status-danger-bg);
    color: var(--glass-status-danger);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-danger-glow);
  }
  .banner-success {
    border-color: var(--glass-status-protected-border);
    background: var(--glass-status-protected-bg);
    color: var(--glass-status-protected);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-protected-glow);
  }
  .btn-primary {
    color: var(--glass-text-inverse);
    background: var(--glass-btn-primary-from);
    border: 1px solid transparent;
    border-radius: var(--glass-radius-sm);
    padding: 0 var(--glass-space-4);
    min-height: 38px;
    font-family: var(--glass-font);
    font-size: var(--glass-type-sm);
    font-weight: var(--glass-weight-medium);
    cursor: pointer;
  }
  .detail-grid {
    display: grid;
    grid-template-columns: 160px 1fr;
    gap: var(--glass-space-1) var(--glass-space-3);
    margin: var(--glass-space-3) 0;
    font-size: var(--glass-type-sm);
  }
  .detail-grid dt {
    color: var(--glass-text-secondary);
    font-weight: var(--glass-weight-semibold);
  }
  .detail-grid dd {
    margin: 0;
  }
</style>
