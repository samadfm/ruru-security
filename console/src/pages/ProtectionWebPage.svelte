<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { Button, Card, PageHeader, EmptyState, Skeleton, InfoTip, StatusPill } from '../lib/ui';
  import help from '../lib/help/protection-web';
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

  const portalNote = $derived(isHomeEdition ? 'No extra licence is needed for blocking. Portal reporting is not used by Ruru.' : 'No Defender for Endpoint license is needed for blocking. Portal reporting is a Microsoft feature Ruru does not use.');

  const webSettings = $derived([
    { key: 'network_protection', label: 'Network Protection', help: 'Blocks connections to malicious IP addresses and domains across Chrome, Firefox, and other apps. Does not cover Edge (see SmartScreen).', locked: false },
    { key: 'smart_screen_enabled', label: 'SmartScreen for Edge', help: isHomeEdition ? 'Blocks malicious websites and downloads in the web browser.' : 'Blocks malicious websites and downloads in Microsoft Edge.', locked: false },
    { key: 'prevent_smart_screen_prompt_override', label: 'Prevent SmartScreen prompt override (files)', help: 'Stops users from bypassing SmartScreen warnings for downloaded files.', locked: false },
    { key: 'enable_smart_screen_in_shell', label: 'SmartScreen for apps and files (shell)', help: 'Checks files and apps launched from Windows shell (Run dialog, Explorer) against SmartScreen reputation.', locked: false },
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
    const defaults: Record<string, string> = {
      network_protection: 'On',
      smart_screen_enabled: 'On',
      prevent_smart_screen_prompt_override: 'On',
      enable_smart_screen_in_shell: 'On',
    };
    return defaults[setting] ?? 'Not configured';
  }

</script>

{#if loading}
  <PageHeader title="Web protection" detail="Network Protection and SmartScreen settings from the active policy template." {help} />
  <div class="glass-settings-skeleton">
    {#each webSettings as s (s.key)}
      <Card><Skeleton lines={2} label={`Loading ${s.label}`} /></Card>
    {/each}
  </div>
{:else if error}
  <PageHeader title="Web protection" detail="Network Protection and SmartScreen settings from the active policy template." {help} />
  <Card><EmptyState title="Could not load web protection settings" detail={error}>{#snippet action()}<Button onclick={load}>Try again</Button>{/snippet}</EmptyState></Card>
{:else}
  <PageHeader title="Web protection" detail="Network Protection and SmartScreen settings from the active policy template." {help} />

  <Card heading="Active template" subheading={policy?.template ?? 'recommended'}>
    <div class="glass-policy-meta">
      {policy ? `Policy: ${policy.name}` : 'No policy assigned'}
    </div>
  </Card>

  <Card heading="How it works">
    <div class="glass-info-notice">
      <p><strong>Web protection:</strong> one switch in the template sets both Network Protection (covers Chrome, Firefox, and other apps) and SmartScreen (covers Edge and Windows shell). Network Protection does not cover Edge; SmartScreen does.</p>
      <p class="glass-prereq-title">Prerequisites per device (shown in device state):</p>
      <ul class="glass-prereq-list">
        <li>Windows Pro or Enterprise</li>
        <li>Defender is the active antivirus</li>
        <li>Real time protection is on</li>
        <li>Behavior monitoring is on</li>
        <li>Cloud protection is on</li>
      </ul>
      <p class="glass-muted">{portalNote}</p>
    </div>
  </Card>

  <div class="glass-settings-grid">
    {#each webSettings as setting (setting.key)}
      <Card>
        <div class="glass-setting-header">
          <div class="glass-setting-info">
            <label class="glass-setting-label">
              {setting.label}
              <InfoTip text={setting.help} />
            </label>
            <p class="glass-setting-value">{getSettingValue(setting.key)}</p>
          </div>
        </div>
        <div class="glass-devices-summary">
          <StatusPill tone="protected">Applied</StatusPill>
          <span>On all devices (simulated)</span>
        </div>
      </Card>
    {/each}
  </div>

  <Card heading="Per device state">
    <p class="glass-muted">Shows the actual state of each web protection setting on each device.</p>
    <div class="glass-device-state-notice">
      <p>Per device state reporting requires the agent to report detailed setting status (B-055 section 1.5). This will show Applied, Pending, Not effective (with missing prerequisite), Managed by Group Policy, Blocked by Tamper Protection, Changed on device, or Failed for each setting on each device.</p>
    </div>
  </Card>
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
  .glass-info-notice {
    padding: var(--glass-space-4);
    border-radius: var(--glass-radius-sm);
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    background: var(--glass-surface-fill);
    backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    -webkit-backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    line-height: 1.6;
  }
  .glass-info-notice p {
    margin: 0 0 var(--glass-space-2);
  }
  .glass-info-notice p:last-child {
    margin-bottom: 0;
  }
  .glass-muted {
    color: var(--glass-text-muted);
    font-size: var(--glass-type-sm);
  }
  .glass-prereq-title {
    font-weight: var(--glass-weight-semibold);
    margin-top: var(--glass-space-3);
    color: var(--glass-text-primary);
    font-size: var(--glass-type-base);
  }
  .glass-prereq-list {
    margin: var(--glass-space-2) 0 0 var(--glass-space-5);
    padding: 0;
    color: var(--glass-text-secondary);
    font-size: var(--glass-type-xs);
  }
  .glass-prereq-list li {
    margin-top: 4px;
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
</style>
