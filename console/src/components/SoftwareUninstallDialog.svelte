<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { Button, Modal, StatusPill } from '../lib/ui';
  import { ruruApi } from '../lib/api';
  import {
    buildUninstallString,
    evaluateUninstallProgress,
    commandOutcomeProgress,
    uninstallStatusLabel,
    uninstallStatusTone,
    type UninstallProgress,
  } from '../lib/software';

  interface Props {
    open: boolean;
    clientId: string;
    deviceId: string;
    deviceName: string;
    programName: string;
    programVersion: string;
    publisher?: string;
    source?: 'msi' | 'winget';
    msiProductCode?: string;
    packageId?: string;
    onclose: () => void;
    onerror: (error: unknown) => void;
  }

  let {
    open,
    clientId,
    deviceId,
    deviceName,
    programName,
    programVersion,
    publisher = '',
    source,
    msiProductCode = '',
    packageId = '',
    onclose,
    onerror,
  }: Props = $props();

  const canConfirm = $derived(
    source === 'msi' ? Boolean(msiProductCode) : Boolean(packageId)
  );

  let submitting = $state(false);
  let commandId = $state('');
  let error = $state('');
  let progress = $state<UninstallProgress>({ status: 'queued', message: '' });
  let pollTimer: number | undefined;
  let stopped = false;
  let pollCount = 0;

  function stopPolling(): void {
    if (pollTimer !== undefined) {
      window.clearInterval(pollTimer);
      pollTimer = undefined;
    }
  }

  async function poll(): Promise<void> {
    if (stopped || !commandId) return;
    pollCount += 1;
    if (pollCount > 300) {
      stopPolling();
      progress = {
        status: 'queued',
        message: 'Still waiting for the device. You can close this window and check Recent operations later.',
      };
      return;
    }
    try {
      const response = await ruruApi.listSoftwareCommandResults(clientId, deviceId);
      if (stopped) return;
      let next = evaluateUninstallProgress(response.results, commandId);
      if (next.status === 'queued') {
        // No software result yet. The device may have refused the command, or it may have
        // expired, so read the command record before telling the admin to keep waiting.
        const list = await ruruApi.listSignedCommands(clientId);
        const outcome = commandOutcomeProgress(list.commands.find((c) => c.command_id === commandId));
        if (outcome) next = outcome;
      }
      if (stopped) return;
      progress = next;
      if (next.status === 'succeeded' || next.status === 'failed') {
        stopPolling();
      }
    } catch {
      // A transient poll failure must not replace the last known state.
    }
  }

  async function confirmUninstall(): Promise<void> {
    if (!canConfirm || submitting) return;
    submitting = true;
    error = '';
    try {
      const payload =
        source === 'msi'
          ? {
              targets: [deviceId],
              source: 'msi' as const,
              msi_product_code: msiProductCode,
              display_name: programName,
              publisher,
              version: programVersion,
            }
          : source === 'winget'
            ? {
                targets: [deviceId],
                source: 'winget' as const,
                package_id: packageId,
                display_name: programName,
                publisher,
                version: programVersion,
              }
            : {
                targets: [deviceId],
                package_id: packageId,
                version: programVersion,
                uninstall_string: buildUninstallString(packageId, programVersion),
              };
      const response = await ruruApi.createSoftwareUninstallCommand(clientId, payload);
      commandId = response.command.command_id;
      progress = {
        status: 'queued',
        message:
          response.command.status === 'pending_signatures'
            ? `Signed 1 of ${response.command.required_signatures}. Uninstalls need ${response.command.required_signatures} different passkeys. Sign again with a second passkey or ask another admin.`
            : 'Waiting for the device to collect the signed command.',
      };
      pollCount = 0;
      void poll();
      stopPolling();
      pollTimer = window.setInterval(() => {
        void poll();
      }, 2000);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Software uninstall failed';
      onerror(err);
    } finally {
      submitting = false;
    }
  }

  onMount(() => {
    return () => {
      stopped = true;
      stopPolling();
    };
  });
</script>

<Modal {open} title="Uninstall software" {onclose}>
  <div class="uninstall-dialog">
    <p>
      Remove <strong>{programName}</strong> version {programVersion} from <strong>{deviceName}</strong>?
    </p>
    {#if !canConfirm}
      <div class="glass-notice glass-notice--warning" role="alert">
        Needs manual removal, this program has no safe silent uninstall yet. Ruru cannot remove this kind of program remotely yet and the admin should remove it on the computer.
      </div>
    {:else}
      <p class="glass-text-secondary">
        Ruru sends a signed command to the device. The agent verifies it, removes the program, and
        reports the result. Your passkey is required when you confirm.
      </p>
    {/if}
    {#if error}
      <div class="glass-notice glass-notice--warning" role="alert">{error}</div>
    {/if}
    {#if commandId}
      <div class="uninstall-status" role="status">
        <StatusPill tone={uninstallStatusTone(progress.status)}>
          {uninstallStatusLabel(progress.status)}
        </StatusPill>
        {#if progress.message}
          <p class="glass-text-secondary">{progress.message}</p>
        {/if}
      </div>
    {/if}
    <div class="glass-action-row">
      {#if commandId}
        <Button variant="secondary" onclick={onclose}>Close</Button>
      {:else}
        <Button variant="secondary" onclick={onclose}>Cancel</Button>
        <Button
          variant="danger"
          loading={submitting}
          disabled={!canConfirm || submitting}
          onclick={() => void confirmUninstall()}
        >
          {submitting ? 'Starting...' : 'Uninstall'}
        </Button>
      {/if}
    </div>
  </div>
</Modal>

<style>
  .uninstall-dialog p {
    margin: 0 0 var(--glass-space-3);
    line-height: 1.5;
  }
  .uninstall-status {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--glass-space-2);
    margin: 0 0 var(--glass-space-4);
  }
  .uninstall-status p {
    margin: 0;
  }
</style>
