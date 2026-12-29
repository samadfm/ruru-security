<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { Button, Modal, Skeleton } from './index';
  import { performPasskeyStepUp, ruruApi, type ApiInstallerBundle } from '../api';

  interface Props {
    open: boolean;
    clientId: string;
    clientName: string;
    onclose: () => void;
  }

  let { open, clientId, clientName, onclose }: Props = $props();

  let busy = $state(false);
  let bundle = $state<ApiInstallerBundle | null>(null);
  let err = $state('');

  // Opening the modal creates a single use 60 minute enrolment token and
  // shows the token and install commands once. Closing and reopening creates
  // a new token; the previous token is never shown again.
  $effect(() => {
    if (!open) {
      busy = false;
      bundle = null;
      err = '';
      return;
    }
    if (busy || bundle || err) return;
    void generate();
  });

  async function generate(): Promise<void> {
    busy = true;
    err = '';
    bundle = null;
    try {
      const label = `Installer for ${clientName.trim() || 'your Company'}`;
      // Must match Go stepUpTokenCreateV1 after canonicalTokenTarget.
      const stepUpPayload = {
        client_id: clientId.trim(),
        label,
        max_uses: 1,
        ttl_hours: 1,
        require_approval: false,
        servers: [],
      };
      const stepup = await performPasskeyStepUp('token.create', stepUpPayload);
      bundle = await ruruApi.generateInstaller(clientId, label, 1, 1, false, stepup, []);
    } catch (e) {
      err = e instanceof Error ? e.message : 'Failed to create installer.';
    } finally {
      busy = false;
    }
  }

  // The server returns the enrolment bundle as a JSON object that holds the token.
  function bundleToken(bundle: ApiInstallerBundle | null): string {
    if (!bundle) return '';
    const eb = bundle.enrollment_bundle;
    if (eb && typeof eb === 'object' && typeof eb.token === 'string' && eb.token.length > 0) {
      return eb.token;
    }
    return '';
  }

  async function copy(text: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      // Clipboard not available; the text can still be selected and copied by hand.
    }
  }
</script>

<Modal open={open} title={`Generate installer for ${clientName}`} onclose={onclose}>
  {#if busy}
    <div class="glass-action-row">
      <Skeleton lines={2} label="Creating installer with passkey confirmation..." />
    </div>
  {:else if err}
    <div class="glass-notice glass-notice--warning" role="alert">{err}</div>
    <div class="glass-action-row" style="margin-top: var(--glass-space-3);">
      <Button variant="primary" onclick={onclose}>Close</Button>
    </div>
  {:else if bundle}
    <p class="installer-desc">
      Single use enrolment token for <strong>{clientName}</strong>. Expires in 60 minutes.
      Shown once, copy the token and command now. They cannot be shown again; generate
      a new installer if you lose them.
    </p>
    <div class="installer-field">
      <label class="installer-label">Enrolment token</label>
      <div class="installer-value">
        <code class="installer-token">{bundleToken(bundle)}</code>
        <Button variant="secondary" size="sm" onclick={() => copy(bundleToken(bundle))}>Copy token</Button>
      </div>
    </div>
    <div class="installer-field">
      <label class="installer-label">Install command (Windows, PowerShell)</label>
      <div class="installer-value">
        <code class="installer-command">{bundle!.powershell_command}</code>
        <Button variant="secondary" size="sm" onclick={() => copy(bundle!.powershell_command)}>Copy command</Button>
      </div>
    </div>
    {#if bundle.shell_command}
      <div class="installer-field">
        <label class="installer-label">Install command (Linux, shell)</label>
        <div class="installer-value">
          <code class="installer-command">{bundle!.shell_command}</code>
          <Button variant="secondary" size="sm" onclick={() => copy(bundle!.shell_command)}>Copy command</Button>
        </div>
      </div>
    {/if}
    <p class="installer-hint">
      Run the command on each computer you want to join your Company. One token enrolls
      one computer (single use).
    </p>
    <div class="glass-action-row" style="margin-top: var(--glass-space-4);">
      <Button variant="primary" onclick={onclose}>Close</Button>
    </div>
  {:else}
    <div class="glass-action-row">
      <Button variant="primary" onclick={generate}>Generate installer</Button>
    </div>
  {/if}
</Modal>

<style>
  .installer-desc {
    margin: 0 0 var(--glass-space-4);
    font-size: var(--glass-type-base);
    color: var(--glass-text-secondary);
  }
  .installer-field {
    margin: 0 0 var(--glass-space-4);
  }
  .installer-label {
    display: block;
    font-size: var(--glass-type-sm);
    font-weight: var(--glass-weight-medium);
    color: var(--glass-text-secondary);
    margin-bottom: var(--glass-space-2);
  }
  .installer-value {
    display: flex;
    gap: var(--glass-space-2);
    align-items: center;
    flex-wrap: wrap;
  }
  .installer-token,
  .installer-command {
    flex: 1;
    min-width: 120px;
    font-family: ui-monospace, monospace;
    font-size: var(--glass-type-sm);
    background: var(--glass-surface-fill);
    border: 1px solid var(--glass-border-subtle);
    border-radius: var(--glass-radius-sm);
    padding: var(--glass-space-2) var(--glass-space-3);
    color: var(--glass-text-primary);
    overflow-wrap: break-word;
    word-break: break-all;
  }
  .installer-hint {
    margin: 0;
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
  }
</style>
