<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { Button, Card, PageHeader, EmptyState, Skeleton, InfoTip, StatusPill, Table } from '../lib/ui';
  import help from '../lib/help/protection-exclusions';
  import {
    ruruApi,
    type ApiClient,
    type ApiPolicy,
    type ApiPolicyTemplateVersion,
  } from '../lib/api';
  interface Props {
    client: ApiClient;
  }

  let { client }: Props = $props();

  let policy = $state<ApiPolicy | null>(null);
  let templateVersion = $state<ApiPolicyTemplateVersion | null>(null);
  let loading = $state(true);
  let error = $state('');

  const exclusionTypes = [
    { type: 'paths', label: 'Path exclusions', help: 'Folders or files to exclude from scanning. Must be full paths. Drive roots, user profiles, Windows folders, and temp folders are refused by the agent floor.', locked: false },
    { type: 'extensions', label: 'Extension exclusions', help: 'File extensions to exclude. Wildcards like *.* or *.exe are refused by the agent floor.', locked: false },
    { type: 'processes', label: 'Process exclusions', help: 'Processes to exclude from scanning. Must be full paths. Process names without full paths are refused.', locked: false },
  ];

  onMount(() => {
    void load();
  });

  async function load(): Promise<void> {
    loading = true;
    error = '';
    try {
      const [policyRes, assignmentRes] = await Promise.all([
        ruruApi.getPolicy(client.id),
        ruruApi.getClientPolicyAssignment(client.id),
      ]);
      policy = policyRes;
      if (assignmentRes.assigned && assignmentRes.assignment) {
        const version = await ruruApi.getPolicyTemplateVersion(assignmentRes.assignment.template_id, assignmentRes.assignment.template_version);
        templateVersion = version;
      }
    } catch (err) {
      error = err instanceof Error ? err.message : 'Could not load exclusions.';
    } finally {
      loading = false;
    }
  }

  function getExclusions(type: string): Array<{ value: string; reason: string; expires: string }> {
    if (!templateVersion?.settings_json) return [];
    const defender = templateVersion.settings_json.defender as { exclusions?: { paths?: Array<{ value: string; reason: string; expires: string }>; extensions?: Array<{ value: string; reason: string; expires: string }>; processes?: Array<{ value: string; reason: string; expires: string }> } } | undefined;
    const exclusions = defender?.exclusions;
    if (!exclusions) return [];
    if (type === 'paths') return exclusions.paths ?? [];
    if (type === 'extensions') return exclusions.extensions ?? [];
    if (type === 'processes') return exclusions.processes ?? [];
    return [];
  }

  function exclusionRows(exclusions: Array<{ value: string; reason: string; expires: string }>) {
    return exclusions.map((exc) => ({ id: exc.value, value: exc.value, reason: exc.reason, expires: exc.expires, status: 'Active' }));
  }

</script>

{#if loading}
  <PageHeader title="Exclusions" detail="Defender exclusions from the active policy template." {help} />
  <div class="glass-settings-skeleton">
    {#each exclusionTypes as e (e.type)}
      <Card><Skeleton lines={3} label={`Loading ${e.label}`} /></Card>
    {/each}
  </div>
{:else if error}
  <PageHeader title="Exclusions" detail="Defender exclusions from the active policy template." {help} />
  <Card><EmptyState title="Could not load exclusions" detail={error}>{#snippet action()}<Button onclick={load}>Try again</Button>{/snippet}</EmptyState></Card>
{:else}
  <PageHeader title="Exclusions" detail="Defender exclusions from the active policy template." {help} />

  <Card heading="Active template" subheading={policy?.template ?? 'recommended'}>
    <div class="glass-policy-meta">
      {policy ? `Policy: ${policy.name}` : 'No policy assigned'}
    </div>
  </Card>

  <Card heading="Safety floor">
    <div class="glass-info-notice">
      <p><strong>Safety floor (agent enforced):</strong> The agent refuses these exclusions even in a signed policy:</p>
      <ul class="glass-floor-list">
        <li>Drive roots (C:\, D:\, etc.)</li>
        <li>User profiles (C:\Users, C:\Users\*)</li>
        <li>Windows folder (C:\Windows)</li>
        <li>Temp folders (%TEMP%, %APPDATA%, %LOCALAPPDATA%)</li>
        <li>Wildcard file names (*.*, *.exe, etc.)</li>
        <li>Process names without full paths</li>
      </ul>
      <p><strong>Expiry:</strong> Each exclusion requires a reason and expires within 90 days. Expired exclusions are removed automatically by the agent (even offline, using its clock floor).</p>
    </div>
  </Card>

  <div class="glass-settings-grid">
    {#each exclusionTypes as exclusion (exclusion.type)}
      {@const exclusions = getExclusions(exclusion.type)}
      <Card>
        <div class="glass-setting-header">
          <div class="glass-setting-info">
            <label class="glass-setting-label">
              {exclusion.label}
              <InfoTip text={exclusion.help} />
            </label>
          </div>
        </div>
        {#if exclusions.length > 0}
          <Table
            columns={[
              { key: 'value', label: 'Value', sortable: false },
              { key: 'reason', label: 'Reason', sortable: false },
              { key: 'expires', label: 'Expires', sortable: false, nowrap: true },
              { key: 'status', label: 'Status', sortable: false, nowrap: true },
            ]}
            rows={exclusionRows(exclusions)}
            caption={`${exclusion.label} with value, reason, expiry, and status`}
          >
            {#snippet cell(row, col)}
              {#if col === 'value'}
                <code>{row.value}</code>
              {:else if col === 'status'}
                <StatusPill tone="protected">Active</StatusPill>
              {:else}
                {row[col] ?? ''}
              {/if}
            {/snippet}
          </Table>
        {:else}
          <p class="glass-muted">No {exclusion.label.toLowerCase()} configured.</p>
        {/if}
      </Card>
    {/each}
  </div>

  <Card heading="Per device state">
    <p class="glass-muted">Shows the actual state of each exclusion on each device.</p>
    <div class="glass-device-state-notice">
      <p>Per device state reporting requires the agent to report detailed setting status (B-055 section 1.5). This will show Applied, Pending, Not effective, Managed by Group Policy, Blocked by Tamper Protection, Changed on device, or Failed for each exclusion on each device.</p>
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
  .glass-muted {
    color: var(--glass-text-muted);
    font-size: var(--glass-type-sm);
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
  .glass-floor-list {
    margin: var(--glass-space-2) 0 0 var(--glass-space-5);
    padding: 0;
    color: var(--glass-text-secondary);
    font-size: var(--glass-type-xs);
  }
  .glass-floor-list li {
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
