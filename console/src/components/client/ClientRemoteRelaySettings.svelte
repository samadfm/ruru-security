<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { ruruApi, type ApiRemoteRelaySettings, type AuthMeResponse } from '../../lib/api';
  import { Card, Button, Badge, Skeleton, LoadError } from '../../lib/ui';

  interface Props {
    clientId: string;
    currentAdmin: AuthMeResponse['admin'] | null;
  }

  let { clientId, currentAdmin }: Props = $props();

  const canManage = $derived(
    currentAdmin?.role === 'owner' || currentAdmin?.role === 'msp_admin'
  );

  let settings = $state<ApiRemoteRelaySettings | null>(null);
  let relayHost = $state('');
  let relayPublicKey = $state('');
  let loading = $state(true);
  let saving = $state(false);
  let errorMsg = $state('');
  let errorStatus = $state<number | null>(null);
  let statusMsg = $state('');

  async function load(): Promise<void> {
    loading = true;
    errorMsg = '';
    errorStatus = null;
    try {
      const res = await ruruApi.getRemoteRelaySettings(clientId);
      settings = res;
      relayHost = res.relay_host ?? '';
      relayPublicKey = res.relay_public_key ?? '';
    } catch (err) {
      const e = err as Error & { status?: number };
      errorMsg = e instanceof Error ? e.message : 'Could not load remote desktop relay settings.';
      errorStatus = e.status ?? null;
    } finally {
      loading = false;
    }
  }

  async function save(e: Event): Promise<void> {
    e.preventDefault();
    if (!canManage) return;
    saving = true;
    errorMsg = '';
    statusMsg = '';
    try {
      const saved = await ruruApi.saveRemoteRelaySettings(clientId, {
        relay_host: relayHost.trim(),
        relay_public_key: relayPublicKey.trim(),
      });
      settings = saved;
      relayHost = saved.relay_host ?? '';
      relayPublicKey = saved.relay_public_key ?? '';
      statusMsg = 'Remote desktop relay saved and audited. Agents will receive the pinned public key in their next signed policy.';
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Could not save remote desktop relay settings.';
    } finally {
      saving = false;
    }
  }

  onMount(() => { void load(); });
</script>

<Card>
  <h2>Remote desktop relay</h2>
  <p class="meta-line">
    Configure your self hosted RustDesk OSS relay server (hbbs and hbbr) for your Company. Changing the relay requires Owner or MSP admin access and passkey confirmation. See docs/REMOTE_RELAY.md on the server for Windows service and Linux systemd setup steps.
  </p>

  {#if loading}
    <Skeleton lines={4} label="Loading remote desktop relay settings" />
  {:else if errorStatus !== null}
    <LoadError status={errorStatus} message={errorMsg} onRetry={load} />
  {:else}
    <div style="margin-top: var(--glass-space-3)">
      {#if settings?.configured}
        <Badge tone="good">Configured</Badge>
      {:else}
        <Badge tone="warning">Not configured</Badge>
      {/if}
    </div>

    {#if !settings?.configured}
      <div class="glass-notice glass-notice--warning" role="status" style="margin-top: var(--glass-space-3)">
        No remote desktop relay is configured for your Company yet. Remote sessions cannot be started until an Owner or MSP admin sets the relay host and public key.
      </div>
    {/if}

    {#if statusMsg}
      <div class="glass-notice glass-notice--success" role="status" style="margin-top: var(--glass-space-3)">
        {statusMsg}
      </div>
    {/if}

    {#if errorMsg}
      <div class="glass-notice glass-notice--warning" role="alert" style="margin-top: var(--glass-space-3)">
        {errorMsg}
      </div>
    {/if}

    {#if !canManage}
      <div class="meta-line" style="margin-top: var(--glass-space-3)">
        Only an installation Owner or MSP admin can change the remote desktop relay host and public key.
      </div>
      {#if settings?.configured}
        <div class="meta-line" style="margin-top: var(--glass-space-2)">
          Relay host: <code>{settings.relay_host}</code>
        </div>
      {/if}
    {:else}
      <form onsubmit={save} style="margin-top: var(--glass-space-4); display: flex; flex-direction: column; gap: var(--glass-space-3); max-width: 520px;">
        <div>
          <label for="remote-relay-host" class="meta-line" style="display: block; margin-bottom: var(--glass-space-1);">
            Relay host (hostname or IP, optional port)
          </label>
          <input
            id="remote-relay-host"
            type="text"
            class="glass-input"
            bind:value={relayHost}
            placeholder="relay.example.co.nz or relay.example.co.nz:21116"
            required
          />
        </div>
        <div>
          <label for="remote-relay-public-key" class="meta-line" style="display: block; margin-bottom: var(--glass-space-1);">
            Relay public key (from id_ed25519.pub on your hbbs server)
          </label>
          <input
            id="remote-relay-public-key"
            type="text"
            class="glass-input"
            bind:value={relayPublicKey}
            placeholder="Paste the base64 public key from id_ed25519.pub"
            required
          />
        </div>
        <div>
          <Button type="submit" disabled={saving || relayHost.trim() === '' || relayPublicKey.trim() === ''}>
            {saving ? 'Saving…' : 'Save relay settings'}
          </Button>
        </div>
      </form>
    {/if}
  {/if}
</Card>
