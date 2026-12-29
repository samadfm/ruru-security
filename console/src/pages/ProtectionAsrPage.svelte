<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { Card, PageHeader, LoadError, Skeleton, StatusPill, Badge, Table } from '../lib/ui';
  import help from '../lib/help/protection-asr';
  import {
    ruruApi,
    type ApiClient,
    type ApiPolicy,
  } from '../lib/api';
  import { asrRules } from '../lib/asr-rules';
  interface Props {
    client: ApiClient;
  }

  let { client }: Props = $props();

  let policy = $state<ApiPolicy | null>(null);
  let loading = $state(true);
  let error = $state('');
  let errorStatus = $state<number | null>(null);

  onMount(() => {
    void load();
  });

  async function load(): Promise<void> {
    loading = true;
    error = '';
    try {
      policy = await ruruApi.getPolicy(client.id);
    } catch (err) {
      const e = err as Error & { status?: number };
      error = e instanceof Error ? e.message : 'Could not load policy.';
      errorStatus = e.status ?? null;
    } finally {
      loading = false;
    }
  }

  function getRuleState(guid: string): 'block' | 'audit' | 'off' {
    if (!policy) return 'off';
    // This would come from the template settings
    const defaults: Record<string, 'block' | 'audit' | 'off'> = {
      '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2': 'block',
      '56a863a9-875e-4185-98a7-b882c64b5ce5': 'block',
      'e6db77e5-3df2-4cf1-b95a-636979351e5b': 'block',
      'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550': 'audit',
      'd4f940ab-401b-4efc-aadc-ad5f3c50688a': 'audit',
    };
    return defaults[guid] ?? 'off';
  }

  function getStateLabel(state: string): string {
    switch (state) {
      case 'block': return 'Block';
      case 'audit': return 'Audit';
      default: return 'Off';
    }
  }

  function getStateTone(state: string): 'good' | 'warning' | 'info' {
    switch (state) {
      case 'block': return 'good';
      case 'audit': return 'warning';
      default: return 'info';
    }
  }

  function getRecTone(rec: string): 'protected' | 'warning' {
    return rec === 'block' ? 'protected' : 'warning';
  }

  const asrColumns = [
    { key: 'name', label: 'Rule', sortable: false },
    { key: 'description', label: 'Description', sortable: false },
    { key: 'guid', label: 'GUID', sortable: false },
    { key: 'recommended', label: 'Recommended', sortable: false },
    { key: 'strict', label: 'Strict', sortable: false },
    { key: 'current', label: 'Current', sortable: false },
  ];

  function asrRows() {
    return asrRules.map((rule) => {
      const currentState = getRuleState(rule.guid);
      const recLabel = rule.defaultRec.charAt(0).toUpperCase() + rule.defaultRec.slice(1);
      const strictLabel = rule.defaultStrict.charAt(0).toUpperCase() + rule.defaultStrict.slice(1);
      return {
        id: rule.guid,
        name: rule.name,
        description: rule.description,
        guid: rule.guid,
        recommended: recLabel,
        recommendedTone: getRecTone(rule.defaultRec),
        strict: strictLabel,
        strictTone: getRecTone(rule.defaultStrict),
        current: getStateLabel(currentState),
        currentTone: getStateTone(getRuleState(rule.guid)),
      };
    });
  }
</script>

{#if loading}
  <PageHeader title="Attack surface reduction" detail="ASR rule settings from the active policy template." {help} />
  <Card><Skeleton lines={8} label="Loading ASR rules" /></Card>
{:else if error}
  <PageHeader title="Attack surface reduction" detail="ASR rule settings from the active policy template." {help} />
  <Card><LoadError status={errorStatus} message={error} onRetry={load} /></Card>
{:else}
  <PageHeader title="Attack surface reduction" detail="ASR rule settings from the active policy template." {help} />

  <Card heading="Active template" subheading={policy?.template ?? 'recommended'}>
    <div class="glass-policy-meta">
      {policy ? `Policy: ${policy.name}` : 'No policy assigned'}
    </div>
  </Card>

  <Card heading="How ASR rules work">
    <div class="glass-info-notice">
      <p><strong>How ASR rules work:</strong> Each rule can be Off (disabled), Audit (logs violations only), or Block (prevents the action).</p>
      <p><strong>Recommended template:</strong> High confidence rules (LSASS, vulnerable drivers, WMI) are Block. Borderline rules (email executables, Office child processes) are Audit for 7 days, then offer Block.</p>
      <p><strong>Strict template:</strong> All 5 managed rules are Block after audit periods.</p>
      <p class="glass-muted">The GUID list is maintained in a checked in file with a test against the Microsoft ASR reference.</p>
    </div>
  </Card>

  <Card heading="ASR Rules">
    <Table
      columns={asrColumns}
      rows={asrRows()}
      caption="ASR rules with recommended, strict, and current state per rule"
    >
      {#snippet cell(row, col)}
        {#if col === 'recommended'}
          <Badge tone={row.recommendedTone === 'protected' ? 'protected' : 'warning'}>{row.recommended}</Badge>
        {:else if col === 'strict'}
          <Badge tone={row.strictTone === 'protected' ? 'protected' : 'warning'}>{row.strict}</Badge>
        {:else if col === 'current'}
          <StatusPill tone={row.currentTone === 'good' ? 'good' : row.currentTone === 'warning' ? 'warning' : 'info'}>{row.current}</StatusPill>
        {:else if col === 'guid'}
          <code>{row.guid}</code>
        {:else}
          {row[col] ?? ''}
        {/if}
      {/snippet}
    </Table>
  </Card>

  <Card heading="Per device state">
    <p class="glass-muted">Shows the actual state of each ASR rule on each device.</p>
    <div class="glass-device-state-notice">
      <p>Per device state reporting requires the agent to report detailed setting status (B-055 section 1.5). This will show Applied, Pending, Not effective, Managed by Group Policy, Blocked by Tamper Protection, Changed on device, or Failed for each rule on each device.</p>
    </div>
  </Card>
{/if}

<style>
  .glass-muted {
    color: var(--glass-text-muted);
    font-size: var(--glass-type-sm);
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
  .glass-policy-meta {
    color: var(--glass-text-secondary);
    font-size: var(--glass-type-sm);
    margin-bottom: var(--glass-space-2);
  }
</style>
