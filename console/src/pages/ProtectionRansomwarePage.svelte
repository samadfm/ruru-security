<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { Button, Card, PageHeader, EmptyState, Skeleton, InfoTip, StatusPill, Badge } from '../lib/ui';
  import help from '../lib/help/protection-ransomware';
  import {
    ruruApi,
    type ApiClient,
    type ApiPolicy,
  } from '../lib/api';
  interface Props {
    client: ApiClient;
  }

  let { client }: Props = $props();

  let policy = $state<ApiPolicy | null>(null);
  let loading = $state(true);
  let error = $state('');

  const ransomwareSettings = [
    { key: 'controlled_folder_access', label: 'Controlled folder access', help: 'Protects documents and folders from unauthorized encryption. Audit mode logs violations. Block mode prevents changes. Block requires 7 days of audit first.', locked: false },
  ];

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
      controlled_folder_access: 'Audit (default in built in templates)',
    };
    return defaults[setting] ?? 'Not configured';
  }

</script>

{#if loading}
  <PageHeader title="Ransomware protection" detail="Controlled Folder Access settings from the active policy template." {help} />
  <div class="glass-settings-skeleton">
    {#each ransomwareSettings as s (s.key)}
      <Card><Skeleton lines={2} label={`Loading ${s.label}`} /></Card>
    {/each}
  </div>
{:else if error}
  <PageHeader title="Ransomware protection" detail="Controlled Folder Access settings from the active policy template." {help} />
  <Card><EmptyState title="Could not load ransomware protection settings" detail={error}>{#snippet action()}<Button onclick={load}>Try again</Button>{/snippet}</EmptyState></Card>
{:else}
  <PageHeader title="Ransomware protection" detail="Controlled Folder Access settings from the active policy template." {help} />

  <Card heading="Active template" subheading={policy?.template ?? 'recommended'}>
    <div class="glass-policy-meta">
      {policy ? `Policy: ${policy.name}` : 'No policy assigned'}
    </div>
  </Card>

  <Card heading="How it works">
    <div class="glass-info-notice">
      <p><strong>Controlled Folder Access:</strong> protects folders like Documents, Pictures, and Desktop from unauthorized changes by untrusted apps.</p>
      <p><strong>Audit mode (default):</strong> logs violations without blocking. Use this to see which apps would be blocked.</p>
      <p><strong>Block mode:</strong> prevents unauthorized apps from modifying protected folders. Can only be chosen after 7 days of audit mode, with audit hits listed so you can allow apps in one click.</p>
      <p class="glass-muted">The agent reports per device state: Applied, Pending, Not effective, Managed by Group Policy, Blocked by Tamper Protection, Changed on device, or Failed.</p>
    </div>
  </Card>

  <div class="glass-settings-grid">
    {#each ransomwareSettings as setting (setting.key)}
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

  <Card heading="Audit hits (last 7 days)">
    <p class="glass-muted">When in Audit mode, violations are recorded here. Review before switching to Block.</p>
    <div class="glass-device-state-notice">
      <p>No audit hits recorded yet. Per device audit data requires agent reporting (B-055 section 3.7).</p>
    </div>
  </Card>

  <Card heading="Per device state">
    <p class="glass-muted">Shows the actual state of Controlled Folder Access on each device.</p>
    <div class="glass-device-state-notice">
      <p>Per device state reporting requires the agent to report detailed setting status (B-055 section 1.5). This will show Applied, Pending, Not effective, Managed by Group Policy, Blocked by Tamper Protection, Changed on device, or Failed.</p>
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
