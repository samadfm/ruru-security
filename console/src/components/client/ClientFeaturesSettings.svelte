<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { ruruApi, type ApiClientFeature, type AuthMeResponse } from '../../lib/api';
  import { Card, Toggle, Badge, Skeleton, LoadError, EmptyState } from '../../lib/ui';

  interface Props {
    clientId: string;
    currentAdmin: AuthMeResponse['admin'] | null;
  }

  let { clientId, currentAdmin }: Props = $props();

  const canManage = $derived(
    currentAdmin?.role === 'owner' || currentAdmin?.role === 'msp_admin' || currentAdmin?.role === 'client_admin'
  );

  const LABELS: Record<string, { title: string; help: string; preview?: boolean }> = {
    vault: { title: 'Password vault', help: 'Lets people on your Company store and share passwords safely. The vault is opened in the Ruru tray app.', preview: true },
    remote_desktop: { title: 'Remote desktop', help: 'Lets your technicians connect to computers of your Company, with a record of every session.' },
    rmm: { title: 'Computer management', help: 'Scripts, services, processes and files on computers of your Company.' },
    ransomware_restore: { title: 'Ransomware restore', help: 'Restore files after a ransomware attack.', preview: true },
    software_install: { title: 'Install and remove software', help: 'Install and uninstall approved programs on computers of your Company.', preview: true },
    application_control: { title: 'Application control', help: 'Decide which programs may run on computers of your Company.', preview: true },
    bitlocker_control: { title: 'BitLocker control', help: 'Turn disk encryption on or off and keep the recovery keys in Ruru.' },
  };

  let features = $state<ApiClientFeature[]>([]);
  let loading = $state(true);
  let errorMsg = $state('');
  let errorStatus = $state<number | null>(null);
  let statusMsg = $state('');
  let savingKey = $state('');

  async function load(): Promise<void> {
    loading = true;
    errorMsg = '';
    errorStatus = null;
    try {
      const res = await ruruApi.getClientFeatures(clientId);
      features = res.features;
    } catch (err) {
      const e = err as Error & { status?: number };
      errorMsg = e instanceof Error ? e.message : 'Could not load features.';
      errorStatus = e.status ?? null;
    } finally {
      loading = false;
    }
  }

  async function change(key: string, enabled: boolean): Promise<void> {
    savingKey = key;
    errorMsg = '';
    statusMsg = '';
    try {
      const res = await ruruApi.setClientFeature(clientId, key, enabled);
      features = res.features;
      statusMsg = 'Saved.';
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Could not save.';
      await load();
    } finally {
      savingKey = '';
    }
  }

  onMount(() => { void load(); });
</script>

<Card>
  <h2>Features for your Company</h2>
  <p class="muted">Switch features on or off for your Company only. A feature that is not offered by the installation owner cannot be switched on here.</p>
  {#if statusMsg}<div class="glass-notice glass-notice--success" role="status"><p>{statusMsg}</p></div>{/if}
  {#if loading}
    <Skeleton />
  {:else if errorMsg}
    <LoadError status={errorStatus} message={errorMsg} onRetry={load} />
  {:else if features.length === 0}
    <EmptyState title="No features offered" detail="The installation owner has not offered any features for your Company yet." />
  {:else}
    <ul class="feature-list">
      {#each features as f (f.key)}
        {@const info = LABELS[f.key] ?? { title: f.key, help: '' }}
        <li class="feature-row">
          <Toggle
            id={`feature-${f.key}`}
            label={info.title}
            help={info.help}
            checked={f.enabled}
            disabled={!canManage || !f.offered || savingKey === f.key}
            onchange={(checked) => change(f.key, checked)}
          />
          <span class="feature-state">{f.enabled ? 'On' : 'Off'}</span>
          {#if info.preview}<Badge>Preview</Badge>{/if}
          {#if !f.offered}<span class="muted">Not offered by the installation owner</span>{/if}
        </li>
      {/each}
    </ul>
  {/if}
</Card>

<style>
  .feature-list { list-style: none; margin: 0; padding: 0; display: grid; gap: var(--glass-space-4); }
  .feature-row { display: flex; flex-wrap: wrap; align-items: center; gap: var(--glass-space-3); }
  .feature-state { font-size: var(--glass-type-base); color: var(--glass-text-primary); min-width: 20px; text-align: center; }
</style>