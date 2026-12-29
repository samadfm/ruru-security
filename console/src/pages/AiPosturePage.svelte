<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { Button, Card, EmptyState, InfoTip, PageHeader, Skeleton, StatusPill, Table } from '../lib/ui';
  import help from '../lib/help/ai-posture';
  import {
    getAIRiskControls,
    getClientAIPosture,
    type ApiAIRiskControl,
    type ApiAIRiskControlsResponse,
    type ApiAIPostureResponse,
    type ApiClient,
    type ApiDevice,
  } from '../lib/api';

  interface Props {
    devices: ApiDevice[];
    clients: ApiClient[];
    selectedClientId: string;
  }

  type StatusPillTone = 'protected' | 'warning' | 'danger' | 'critical' | 'info' | 'good';
  type ClientState = 'pass' | 'fail' | 'not_checked';
  type TableRow = Record<string, string | number | boolean | undefined | null>;

  let { devices, clients = [], selectedClientId = '' }: Props = $props();

  let controlsData = $state<ApiAIRiskControlsResponse | null>(null);
  let postureData = $state<ApiAIPostureResponse | null>(null);
  let loading = $state(true);
  let error = $state('');

  const selectedClient = $derived(clients.find((c) => c.id === selectedClientId) ?? null);
  const clientDevices = $derived(devices.filter((d) => d.tenant_id === selectedClientId));

  const controlColumns = [
    { key: 'title', label: 'Control', sortable: false },
    { key: 'severity', label: 'Severity', sortable: false },
    { key: 'check', label: 'How it is checked', sortable: false },
    { key: 'state', label: 'Status', sortable: false },
    { key: 'remediation', label: 'What to do', sortable: false },
  ];

  function stateForControl(control: ApiAIRiskControl): ClientState {
    if (control.check === 'manual') return 'not_checked';
    const devicesWithResults = postureData?.devices ?? [];
    if (devicesWithResults.length === 0) return 'not_checked';
    let allPass = true;
    for (const device of devicesWithResults) {
      const result = device.results.find((item) => item.control_id === control.check);
      if (result?.state === 'fail') return 'fail';
      if (result?.state !== 'pass') allPass = false;
    }
    return allPass ? 'pass' : 'not_checked';
  }

  function stateLabel(state: ClientState): { label: string; tone: StatusPillTone } {
    switch (state) {
      case 'pass':
        return { label: 'Pass', tone: 'protected' };
      case 'fail':
        return { label: 'Fail', tone: 'danger' };
      default:
        return { label: 'Not checked', tone: 'info' };
    }
  }

  function toClientState(value: unknown): ClientState {
    return value === 'pass' || value === 'fail' ? value : 'not_checked';
  }

  function severityLabel(severity: string): string {
    if (!severity) return 'Not set';
    return severity.charAt(0).toUpperCase() + severity.slice(1);
  }

  function checkLabel(control: ApiAIRiskControl): string {
    if (control.check === 'manual') return 'Manual check';
    return `Agent check ${control.check}`;
  }

  const domainTables = $derived.by(() => {
    const data = controlsData;
    if (!data) return [];
    return data.risk_domains
      .map((domain) => ({
        name: domain,
        controls: data.controls.filter((control) => control.risk_domain === domain),
      }))
      .filter((group) => group.controls.length > 0);
  });

  const clientStateCounts = $derived.by(() => {
    const counts = { pass: 0, fail: 0, notChecked: 0 };
    for (const control of controlsData?.controls ?? []) {
      const state = stateForControl(control);
      if (state === 'pass') counts.pass += 1;
      else if (state === 'fail') counts.fail += 1;
      else counts.notChecked += 1;
    }
    return counts;
  });

  function rowsFor(controls: ApiAIRiskControl[]): TableRow[] {
    return controls.map((control) => {
      const state = stateForControl(control);
      return {
        id: control.id,
        title: control.title,
        severity: severityLabel(control.severity),
        check: checkLabel(control),
        state,
        remediation: control.remediation,
      };
    });
  }

  const summaryLine = $derived.by(() => {
    if (loading) return 'Loading AI risks for your Company.';
    if (!controlsData || !postureData) return 'AI risk checks are not available.';
    if (clientDevices.length === 0) return 'No computers in your Company.';
    if (clientStateCounts.fail > 0) {
      return `${clientStateCounts.fail} ${clientStateCounts.fail === 1 ? 'control needs' : 'controls need'} attention for your Company.`;
    }
    if (clientStateCounts.notChecked > 0) {
      return `${clientStateCounts.pass} pass, ${clientStateCounts.notChecked} not checked.`;
    }
    return 'All automatic AI risk checks pass.';
  });

  onMount(() => {
    void load();
  });

  $effect(() => {
    void selectedClientId;
    void load();
  });

  async function load(): Promise<void> {
    if (!selectedClientId) {
      loading = false;
      return;
    }
    loading = true;
    error = '';
    try {
      const [controls, posture] = await Promise.all([
        getAIRiskControls(),
        getClientAIPosture(selectedClientId),
      ]);
      controlsData = controls;
      postureData = posture;
    } catch (err) {
      error = err instanceof Error ? err.message : 'AI risk checks could not be loaded.';
    } finally {
      loading = false;
    }
  }

  function retry(): void {
    void load();
  }
</script>

{#if loading}
  <PageHeader title="AI posture" detail="Read only AI risk checks for the selected Client." {help} />
  <Card>
    <Skeleton lines={4} label="Loading AI risk summary" />
    <Skeleton lines={8} label="Loading AI risk controls" />
  </Card>
{:else if error}
  <PageHeader title="AI posture" detail="Read only AI risk checks for the selected Client." {help} />
  <Card>
    <EmptyState title="Could not load AI posture" detail={error}>
      {#snippet action()}
        <Button onclick={retry}>Try again</Button>
      {/snippet}
    </EmptyState>
  </Card>
{:else if !selectedClient}
  <PageHeader title="AI posture" detail="Read only AI risk checks for the selected Client." {help} />
  <Card>
    <EmptyState title="Choose a Company" detail="Select a Company from the sidebar to see AI risk checks for its computers." />
  </Card>
{:else if clientDevices.length === 0}
  <PageHeader title="AI posture" detail="Read only AI risk checks for the selected Client." {help} />
  <Card>
    <EmptyState title="No computers in your Company" detail="Add a computer to see its AI risk checks.">
      {#snippet action()}
        <Button>Add your first computer</Button>
      {/snippet}
    </EmptyState>
  </Card>
{:else if controlsData && domainTables.length > 0}
  <PageHeader title="AI posture" detail={summaryLine} {help} />
  <Card>
    <p class="ai-summary">
      {summaryLine}
      <InfoTip text="Pass means every computer in your Company passed the check. Fail means at least 1 computer failed. Not checked means the check is manual or has not reported yet." />
    </p>
    <p class="ai-source">
      Control codes refer to the MIT AI Risk Repository. Related reading:
      <a href="https://genai.owasp.org" target="_blank" rel="noopener noreferrer">OWASP GenAI Security Project</a>.
      Controls are written by Ruru in plain words.
    </p>
    <div class="ai-stack">
      {#each domainTables as group (group.name)}
        <Card heading={group.name} subheading={`${group.controls.length} ${group.controls.length === 1 ? 'control' : 'controls'}`}>
          <Table
            columns={controlColumns}
            rows={rowsFor(group.controls)}
            caption={`${group.name} AI risk controls for your Company`}
          >
            {#snippet cell(row, key)}
              {@const state = toClientState(row.state)}
              {#if key === 'title'}
                <strong class="ai-control-title">{row.title}</strong>
                <span class="ai-control-id">{row.id}</span>
              {:else if key === 'state'}
                <StatusPill tone={stateLabel(state).tone}>{stateLabel(state).label}</StatusPill>
              {:else if key === 'severity'}
                <span class="ai-severity">{row.severity}</span>
              {:else}
                {row[key] ?? ''}
              {/if}
            {/snippet}
          </Table>
        </Card>
      {/each}
    </div>
  </Card>
{:else}
  <PageHeader title="AI posture" detail="Read only AI risk checks for the selected Client." {help} />
  <Card>
    <EmptyState title="No AI risk controls found" detail="The control catalog is empty or could not be shown.">
      {#snippet action()}
        <Button onclick={retry}>Try again</Button>
      {/snippet}
    </EmptyState>
  </Card>
{/if}

<style>
  .ai-summary {
    color: var(--glass-text-secondary);
    margin: 0 0 var(--glass-space-2);
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--glass-space-1);
  }
  .ai-source {
    color: var(--glass-text-muted);
    font-size: var(--glass-type-sm);
    margin: 0 0 var(--glass-space-4);
  }
  .ai-source a {
    color: var(--glass-status-info);
    text-decoration: none;
  }
  .ai-source a:hover {
    text-decoration: underline;
  }
  .ai-stack {
    display: grid;
    gap: var(--glass-space-4);
  }
  .ai-control-title {
    display: block;
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-primary);
  }
  .ai-control-id {
    display: block;
    font-size: var(--glass-type-xs);
    letter-spacing: 0.04em;
    text-transform: uppercase;
    color: var(--glass-text-muted);
  }
  .ai-severity {
    font-weight: var(--glass-weight-medium);
    color: var(--glass-text-secondary);
  }
</style>
