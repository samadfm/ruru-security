<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { Button, Card, PageHeader, EmptyState, Skeleton, InfoTip, StatusPill, Badge, Toggle, Modal, Select } from '../lib/ui';
  import help from '../lib/help/protection-antivirus';
  import { MODULE_CATALOG } from '../lib/catalog';
  import {
    ruruApi,
    type ApiClient,
    type ApiPolicy,
  } from '../lib/api';
  interface Props {
    client: ApiClient;
  }

  let { client }: Props = $props();
  const isHomeEdition = $derived(client.edition === 'home');

  let policy = $state<ApiPolicy | null>(null);
  let loading = $state(true);
  let error = $state('');

  let createOpen = $state(false);
  let creating = $state(false);
  let createError = $state('');
  let template = $state<'recommended' | 'strict'>('recommended');
  let enabledModules = $state<Record<string, boolean>>(initialModules());

  function initialModules(): Record<string, boolean> {
    const modules: Record<string, boolean> = {};
    for (const mod of MODULE_CATALOG) {
      modules[mod.id] = client.default_modules?.[mod.id] ?? mod.defaultOn;
    }
    return modules;
  }

  const pageDetail = $derived(isHomeEdition ? 'Settings for the built in antivirus from the active policy template.' : 'Microsoft Defender settings from the active policy template.');

  const avSettings = $derived([
    { key: 'real_time_protection', label: 'Real time protection', help: 'Continuously monitors files and processes for malware. Always enforced on in built in templates.', locked: true },
    { key: 'behavior_monitoring', label: 'Behavior monitoring', help: 'Detects suspicious behavior patterns even without a signature match.', locked: false },
    { key: 'cloud_protection', label: 'Cloud delivered protection', help: isHomeEdition ? 'Uses cloud lookup to block new and emerging threats faster.' : 'Uses Microsoft cloud to block new and emerging threats faster.', locked: false },
    { key: 'automatic_sample_submission', label: 'Automatic sample submission', help: isHomeEdition ? 'Sends safe samples to the cloud to improve detection. Only safe samples are sent.' : 'Sends safe samples to Microsoft to improve detection. Only safe samples are sent.', locked: false },
    { key: 'pua_blocking', label: 'Potentially unwanted app blocking', help: 'Blocks applications that may be unwanted but are not strictly malware.', locked: false },
    { key: 'network_protection', label: 'Network protection', help: 'Blocks connections to known malicious IP addresses and domains across all browsers and apps.', locked: false },
    { key: 'smart_screen_enabled', label: 'SmartScreen for Edge', help: isHomeEdition ? 'Blocks malicious websites and downloads in the web browser.' : 'Blocks malicious websites and downloads in Microsoft Edge.', locked: false },
    { key: 'prevent_smart_screen_prompt_override', label: 'Prevent SmartScreen prompt override', help: 'Stops users from bypassing SmartScreen warnings for files.', locked: false },
    { key: 'enable_smart_screen_in_shell', label: 'SmartScreen for apps and files', help: 'Checks files and apps launched from Windows shell against SmartScreen reputation.', locked: false },
    { key: 'cloud_block_level', label: 'Cloud block level', help: 'Default: standard blocking. High: more aggressive. High plus: even more aggressive. Zero tolerance: blocks unknown files.', locked: false },
    { key: 'scheduled_scan', label: 'Scheduled scan', help: 'Quick scan daily or full scan weekly at a set time.', locked: false },
    { key: 'signature_update_interval_hours', label: 'Signature update interval', help: isHomeEdition ? 'How often to check for new antivirus signatures (hours).' : 'How often to check for new Defender signatures (hours).', locked: false },
  ]);

  onMount(() => {
    void load();
  });

  async function load(): Promise<void> {
    loading = true;
    error = '';
    try {
      policy = await ruruApi.getPolicy(client.id);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Could not load policy.';
    } finally {
      loading = false;
    }
  }

  function getSettingValue(setting: string): string {
    if (!policy) return 'Not set';
    // This would come from the template settings in a real implementation
    const defaults: Record<string, string> = {
      real_time_protection: 'On (enforced)',
      behavior_monitoring: 'On',
      cloud_protection: 'On',
      automatic_sample_submission: 'On (safe samples only)',
      pua_blocking: 'Block',
      network_protection: 'On',
      smart_screen_enabled: 'On',
      prevent_smart_screen_prompt_override: 'On',
      enable_smart_screen_in_shell: 'On',
      cloud_block_level: 'Default',
      scheduled_scan: 'Quick daily at 02:00',
      signature_update_interval_hours: '4 hours',
    };
    return defaults[setting] ?? 'Not configured';
  }

  function openCreatePolicy(): void {
    createError = '';
    template = policy?.template ?? 'recommended';
    for (const mod of MODULE_CATALOG) {
      enabledModules[mod.id] = client.default_modules?.[mod.id] ?? mod.defaultOn;
    }
    createOpen = true;
  }

  function closeCreatePolicy(): void {
    createOpen = false;
    createError = '';
  }

  async function createPolicy(): Promise<void> {
    creating = true;
    createError = '';
    try {
      await ruruApi.savePolicy(client.id, {
        name: policy?.name ?? 'Client Protection Policy',
        template,
        modules: enabledModules,
      });
      closeCreatePolicy();
      await load();
    } catch (err) {
      createError = err instanceof Error ? err.message : 'Failed to create policy.';
    } finally {
      creating = false;
    }
  }
</script>

{#if loading}
  <PageHeader title="Antivirus" detail={pageDetail} {help} />
  <div class="glass-settings-skeleton">
    {#each avSettings as s (s.key)}
      <Card><Skeleton lines={2} label={`Loading ${s.label}`} /></Card>
    {/each}
  </div>
{:else if error}
  <PageHeader title="Antivirus" detail={pageDetail} {help} />
  <Card><EmptyState title="Could not load antivirus settings" detail={error}>{#snippet action()}<Button onclick={load}>Try again</Button>{/snippet}</EmptyState></Card>
{:else}
  <PageHeader title="Antivirus" detail={pageDetail} {help} />

  <Card heading="Active template" subheading={policy?.template ?? 'recommended'}>
    <div class="glass-policy-meta">
      {policy ? `Policy: ${policy.name}` : 'No policy assigned'}
    </div>
    <div class="glass-action-row">
      <Button variant="primary" onclick={openCreatePolicy}>Create policy</Button>
    </div>
  </Card>

  <div class="glass-settings-grid">
    {#each avSettings as setting (setting.key)}
      <Card>
        <div class="glass-setting-header">
          <div class="glass-setting-info">
            <label class="glass-setting-label">
              {setting.label}
              <InfoTip text={setting.help} />
            </label>
            <p class="glass-setting-value">{getSettingValue(setting.key)}</p>
          </div>
          {#if setting.locked}
            <Badge tone="info">Locked</Badge>
          {/if}
        </div>
        <div class="glass-devices-summary">
          <StatusPill tone="protected">Applied</StatusPill>
          <span>On all devices (simulated)</span>
        </div>
      </Card>
    {/each}
  </div>

  <Card heading="Per device state">
    <p class="glass-muted">Shows the actual state of each antivirus setting on each device.</p>
    <div class="glass-device-state-notice">
      <p>Per device state reporting requires the agent to report detailed setting status (B-055 section 1.5). This will show Applied, Pending, Not effective, Managed by Group Policy, Blocked by Tamper Protection, Changed on device, or Failed for each setting on each device.</p>
    </div>
  </Card>

  <!-- Create policy dialog -->
  {#if createOpen}
    <Modal open={createOpen} title="Create policy" onclose={closeCreatePolicy}>
      <div class="glass-create-policy">
        {#if createError}
          <div class="glass-error-banner" role="alert">{createError}</div>
        {/if}
        <div class="glass-setting-row">
          <label class="glass-setting-label">Policy template
            <InfoTip text="Recommended is the default baseline for small businesses. Strict enforces every supported control." />
          </label>
          <Select id="create-policy-template" label="Template" bind:value={template} options={[{ value: 'recommended', label: 'Recommended' }, { value: 'strict', label: 'Strict' }]} />
        </div>
        <p class="glass-muted">Protection modules</p>
        {#each MODULE_CATALOG as mod (mod.id)}
          <Toggle id={`create-policy-module-${mod.id}`} label={mod.name} bind:checked={enabledModules[mod.id]} />
        {/each}
        <div class="glass-editor-actions">
          <Button variant="secondary" onclick={closeCreatePolicy} disabled={creating}>Cancel</Button>
          <Button variant="primary" loading={creating} disabled={creating} onclick={createPolicy}>
            {creating ? 'Creating...' : 'Create policy'}
          </Button>
        </div>
      </div>
    </Modal>
  {/if}
{/if}

<style>
  .glass-settings-skeleton {
    display: grid;
    gap: var(--glass-space-4);
  }
  .glass-policy-meta {
    margin: var(--glass-space-1) 0 var(--glass-space-4);
    color: var(--glass-text-secondary);
    font-size: var(--glass-type-base);
  }
  .glass-muted {
    color: var(--glass-text-muted);
    font-size: var(--glass-type-sm);
  }
  .glass-settings-grid {
    display: grid;
    gap: var(--glass-space-4);
    margin-top: var(--glass-space-4);
  }
  .glass-setting-header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: var(--glass-space-3);
    margin-bottom: var(--glass-space-3);
  }
  .glass-setting-info {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-1);
    min-width: 0;
  }
  .glass-setting-label {
    font-weight: var(--glass-weight-semibold);
    font-size: var(--glass-type-base);
    display: flex;
    align-items: center;
    gap: var(--glass-space-1);
    color: var(--glass-text-primary);
  }
  .glass-setting-value {
    margin: 0;
    font-size: var(--glass-type-xs);
    color: var(--glass-text-secondary);
  }
  .glass-devices-summary {
    display: flex;
    align-items: center;
    gap: var(--glass-space-2);
    margin-top: var(--glass-space-3);
    padding-top: var(--glass-space-3);
    border-top: 1px solid rgba(255, 255, 255, 0.08);
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
  }
  .glass-devices-summary span {
    color: var(--glass-text-muted);
  }
  .glass-device-state-notice {
    padding: var(--glass-space-4);
    border-radius: var(--glass-radius-sm);
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    background: var(--glass-surface-fill);
    backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    -webkit-backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
    line-height: 1.6;
  }
  .glass-create-policy {
    display: grid;
    gap: var(--glass-space-4);
    max-height: 70vh;
    overflow-y: auto;
    padding: var(--glass-space-4);
  }
  .glass-create-policy .glass-setting-row {
    display: flex;
    align-items: center;
    gap: var(--glass-space-3);
    flex-wrap: wrap;
  }
  .glass-editor-actions {
    display: flex;
    justify-content: flex-end;
    gap: var(--glass-space-2);
    padding-top: var(--glass-space-4);
    border-top: 1px solid rgba(255, 255, 255, 0.08);
  }
  .glass-error-banner {
    padding: var(--glass-space-3);
    border-radius: var(--glass-radius-sm);
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    background: var(--glass-status-danger-bg);
    color: var(--glass-status-danger);
    font-size: var(--glass-type-xs);
    margin-bottom: var(--glass-space-3);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-danger-glow);
  }
</style>
