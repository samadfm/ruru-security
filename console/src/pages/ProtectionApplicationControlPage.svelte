<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import {
    Button,
    Card,
    PageHeader,
    EmptyState,
    Skeleton,
    StatusPill,
    Input,
    Modal,
    Select,
    Table,
    Badge,
  } from '../lib/ui';
  import help from '../lib/help/protection-application-control';
  import {
    ruruApi,
    type ApiClient,
    type ApiAppControlSettings,
    type ApiAppControlAllowListEntry,
    type ApiAppControlAuditEvent,
    type ApiDeviceAppControlState,
    type AppControlMode,
    type ApiStepUpProof,
  } from '../lib/api';
  import { performPasskeyStepUp } from '../lib/api';

  let { client }: { client: ApiClient } = $props();

  let settings = $state<ApiAppControlSettings | null>(null);
  let allowList = $state<ApiAppControlAllowListEntry[]>([]);
  let auditEvents = $state<ApiAppControlAuditEvent[]>([]);
  let deviceStates = $state<ApiDeviceAppControlState[]>([]);
  let loading = $state(true);
  let error = $state('');
  let saving = $state(false);
  let showAddEntryModal = $state(false);
  let newEntry = $state<ApiAppControlAllowListEntry>({ id: '', type: 'publisher', value: '', friendly_name: '' });
  let addingEntry = $state(false);
  let showStepUpModal = $state(false);
  let pendingModeChange: AppControlMode | null = null;

  const modeOptions = [
    { value: 'off' as AppControlMode, label: 'Off', description: 'Application control is disabled' },
    { value: 'audit' as AppControlMode, label: 'Audit', description: 'Logs what would be blocked without preventing execution' },
    { value: 'enforce' as AppControlMode, label: 'Enforce', description: 'Actively blocks applications not on the allow list (requires step up)' },
  ];

  onMount(() => {
    void load();
  });

  async function load(): Promise<void> {
    loading = true;
    error = '';
    try {
      const [settingsRes, allowListRes, auditRes, stateRes] = await Promise.all([
        ruruApi.getAppControlSettings(client.id),
        ruruApi.listAppControlAllowList(client.id),
        ruruApi.listAppControlAuditEvents(client.id, { limit: 100 }),
        ruruApi.listDeviceAppControlState(client.id),
      ]);
      settings = settingsRes;
      allowList = allowListRes.entries;
      auditEvents = auditRes.events;
      deviceStates = stateRes.states;
    } catch (err) {
      error = err instanceof Error ? err.message : 'Could not load application control settings.';
    } finally {
      loading = false;
    }
  }

  function getModeLabel(mode: AppControlMode): string {
    return modeOptions.find((m) => m.value === mode)?.label ?? mode;
  }

  function getModeTone(mode: AppControlMode): 'good' | 'warning' | 'info' {
    switch (mode) {
      case 'enforce': return 'good';
      case 'audit': return 'warning';
      default: return 'info';
    }
  }

  async function changeMode(newMode: AppControlMode): Promise<void> {
    if (!settings) return;

    // Enforce mode requires step up
    if (newMode === 'enforce' && settings.mode !== 'enforce') {
      pendingModeChange = newMode;
      showStepUpModal = true;
      return;
    }

    await saveSettings({ mode: newMode });
  }

  async function handleStepUpComplete(proof: ApiStepUpProof): Promise<void> {
    showStepUpModal = false;
    if (pendingModeChange) {
      await saveSettings({ mode: pendingModeChange, stepup: proof });
      pendingModeChange = null;
    }
  }

  async function saveSettings(updates: Partial<ApiAppControlSettings> & { stepup?: ApiStepUpProof }): Promise<void> {
    if (!settings) return;
    saving = true;
    try {
      const payload = {
        mode: updates.mode ?? settings.mode,
        audit_period_days: updates.audit_period_days ?? settings.audit_period_days,
        allow_list: updates.allow_list ?? settings.allow_list,
        change_summary: `Changed mode to ${updates.mode ?? settings.mode}`,
        stepup: updates.stepup,
      };
      const updated = await ruruApi.updateAppControlSettings(settings.template_id, payload);
      settings = updated;
      allowList = updated.allow_list;
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to save settings.';
    } finally {
      saving = false;
    }
  }

  function handleAuditPeriodChange(e: Event): void {
    saveSettings({ audit_period_days: parseInt((e.target as HTMLInputElement).value, 10) });
  }

  function openAddEntryModal(): void {
    newEntry = { id: '', type: 'publisher', value: '', friendly_name: '' };
    showAddEntryModal = true;
  }

  async function addEntry(): Promise<void> {
    if (!settings || !newEntry.value.trim()) return;
    addingEntry = true;
    try {
      const entry: ApiAppControlAllowListEntry = {
        id: '',
        type: newEntry.type!,
        value: newEntry.value.trim(),
        friendly_name: newEntry.friendly_name.trim(),
      };
      const created = await ruruApi.addAppControlAllowListEntry(settings.template_id, entry);
      allowList = [...allowList, created];
      settings = { ...settings, allow_list: allowList };
      showAddEntryModal = false;
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to add allow list entry.';
    } finally {
      addingEntry = false;
    }
  }

  async function deleteEntry(entryId: string): Promise<void> {
    if (!settings) return;
    if (!confirm('Delete this allow list entry?')) return;
    try {
      await ruruApi.deleteAppControlAllowListEntry(settings.template_id, entryId);
      allowList = allowList.filter((e) => e.id !== entryId);
      settings = { ...settings, allow_list: allowList };
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to delete allow list entry.';
    }
  }

  function getTypeLabel(type: string): string {
    switch (type) {
      case 'publisher': return 'Publisher (certificate)';
      case 'path': return 'File path';
      case 'hash': return 'File hash (SHA-256)';
      default: return type;
    }
  }

  function getRuleTypeLabel(type: string): string {
    switch (type) {
      case 'publisher': return 'Publisher';
      case 'path': return 'Path';
      case 'hash': return 'Hash';
      default: return type;
    }
  }

  function getActionLabel(action: string): string {
    return action === 'would_block' ? 'Would block' : 'Allowed';
  }

  function formatDate(dateStr: string): string {
    return new Date(dateStr).toLocaleString();
  }
</script>

{#if loading}
  <PageHeader title="Application control" detail="WDAC supplemental policy settings from the active policy template." {help} />
  <Card><Skeleton lines={6} label="Loading application control" /></Card>
{:else if error}
  <PageHeader title="Application control" detail="WDAC supplemental policy settings from the active policy template." {help} />
  <Card><EmptyState title="Could not load application control" detail={error}>{#snippet action()}<Button onclick={load}>Try again</Button>{/snippet}</EmptyState></Card>
{:else}
  <PageHeader title="Application control" detail="WDAC supplemental policy settings from the active policy template." {help} />

  <Card heading="Active template" subheading={settings?.template_id ?? 'Unknown'}>
    <div class="glass-policy-meta">
      Version {settings?.template_version ?? 0} · Updated {settings?.updated_at ? formatDate(settings.updated_at) : 'Unknown'}
    </div>
  </Card>

  <Card heading="Mode">
    <div class="glass-info-notice">
      <p><strong>Off:</strong> Application control is disabled. No WDAC policy is deployed.</p>
      <p><strong>Audit:</strong> WDAC policy is deployed in audit mode. Applications not on the allow list are logged but not blocked. Use this mode to discover what would be blocked before enforcing.</p>
      <p><strong>Enforce:</strong> WDAC policy is deployed in enforce mode. Applications not on the allow list are blocked from running. Requires passkey step-up to enable.</p>
      <p class="glass-muted">Windows system components and the Ruru agent are never blocked regardless of mode.</p>
    </div>

    <div class="glass-mode-selector">
      {#each modeOptions as option (option.value)}
        <label class="glass-mode-option {settings?.mode === option.value ? 'active' : ''}">
          <input
            type="radio"
            name="app-control-mode"
            value={option.value}
            checked={settings?.mode === option.value}
            onchange={() => changeMode(option.value)}
            disabled={saving}
          />
          <div class="glass-mode-option-content">
            <strong>{option.label}</strong>
            <span class="glass-muted">{option.description}</span>
          </div>
          {#if settings?.mode === option.value}
            <StatusPill tone={getModeTone(option.value)}>Active</StatusPill>
          {/if}
        </label>
      {/each}
    </div>

    {#if settings?.mode === 'audit' || settings?.mode === 'enforce'}
      <div class="glass-audit-period">
        <Input
          id="audit-period-days"
          label="Minimum audit period (days)"
          type="number"
          value={String(settings?.audit_period_days ?? 7)}
          oninput={handleAuditPeriodChange}
          disabled={saving}
          tip="Enforce mode can only be enabled after the audit period has elapsed. Default is 7 days, maximum 30."
        />
        {#if settings?.audit_started_at}
          <p class="glass-muted">Audit started: {formatDate(settings.audit_started_at)}</p>
        {/if}
      </div>
    {/if}
  </Card>

  <Card heading="Allow list">
    <div class="glass-card-header">
      <h3 class="glass-card-title">Allow list</h3>
      <Button onclick={openAddEntryModal} disabled={saving}>Add entry</Button>
    </div>

    {#if allowList.length === 0}
      <EmptyState title="No allow list entries" detail="Add publisher certificates, file paths, or file hashes to permit specific applications." />
    {:else}
      <Table
        columns={[
          { key: 'type', label: 'Type', sortable: false },
          { key: 'value', label: 'Value', sortable: false },
          { key: 'friendly_name', label: 'Friendly name', sortable: false },
          { key: 'actions', label: 'Actions', sortable: false },
        ]}
        rows={allowList.map((entry) => ({
          id: entry.id,
          type: getTypeLabel(entry.type),
          value: entry.value,
          friendly_name: entry.friendly_name || '-',
        }))}
        caption="Application control allow list entries with type, value, friendly name, and actions"
      >
        {#snippet cell(row, col)}
          {#if col === 'type'}
            <Badge tone="info">{row.type}</Badge>
          {:else if col === 'value'}
            <code>{row.value}</code>
          {:else if col === 'actions'}
            <Button variant="secondary" size="sm" onclick={() => deleteEntry(String(row.id))} disabled={saving}>Delete</Button>
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
    {/if}
  </Card>

  <Card heading="Audit events">
    <p class="glass-muted">Shows applications that would be blocked in audit mode or were blocked in enforce mode.</p>

    {#if auditEvents.length === 0}
      <EmptyState title="No audit events" detail="Audit events will appear here when devices report application control violations." />
    {:else}
      <Table
        columns={[
          { key: 'device', label: 'Device', sortable: false },
          { key: 'file_path', label: 'File path', sortable: false },
          { key: 'rule_type', label: 'Rule type', sortable: false },
          { key: 'action', label: 'Action', sortable: false },
          { key: 'reported', label: 'Reported', sortable: false },
        ]}
        rows={auditEvents.map((event) => ({
          id: event.id,
          device: event.device_hostname || event.device_id,
          file_path: event.file_path,
          rule_type: getRuleTypeLabel(event.rule_type),
          action: getActionLabel(event.action),
          reported: formatDate(event.reported_at),
        }))}
        caption="Application control audit events with device, file path, rule type, action, and reported time"
      >
        {#snippet cell(row, col)}
          {#if col === 'rule_type'}
            <Badge tone="info">{row.rule_type}</Badge>
          {:else if col === 'action'}
            <StatusPill tone={row.action === 'Would block' ? 'warning' : 'good'}>{row.action}</StatusPill>
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
    {/if}
  </Card>

  <Card heading="Per device state">
    <p class="glass-muted">Shows the WDAC policy deployment status on each device.</p>

    {#if deviceStates.length === 0}
      <EmptyState title="No devices" detail="No devices are currently assigned to this client." />
    {:else}
      <Table
        columns={[
          { key: 'device', label: 'Device', sortable: false },
          { key: 'mode', label: 'Mode', sortable: false },
          { key: 'wdac_status', label: 'WDAC status', sortable: false },
          { key: 'policy_id', label: 'Policy ID', sortable: false },
          { key: 'reported', label: 'Last reported', sortable: false },
        ]}
        rows={deviceStates.map((state) => ({
          id: state.device_id,
          device: state.device_hostname || state.device_id,
          mode: getModeLabel(state.mode),
          modeTone: getModeTone(state.mode),
          wdac_status: state.wdac_status,
          wdacStatusTone: state.wdac_status === 'applied' ? 'good' : state.wdac_status === 'pending' || state.wdac_status === 'failed' ? 'warning' : 'info',
          policy_id: state.wdac_policy_id || '-',
          reported: formatDate(state.last_reported_at),
        }))}
        caption="Per device WDAC policy deployment status with device, mode, status, policy ID, and last reported time"
      >
        {#snippet cell(row, col)}
          {#if col === 'mode'}
            <StatusPill tone={row.modeTone === 'good' ? 'good' : row.modeTone === 'warning' ? 'warning' : 'info'}>{row.mode}</StatusPill>
          {:else if col === 'wdac_status'}
            <StatusPill tone={row.wdacStatusTone === 'good' ? 'good' : row.wdacStatusTone === 'warning' ? 'warning' : 'info'}>{row.wdac_status}</StatusPill>
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
    {/if}
  </Card>

  {#if showAddEntryModal}
    <Modal title="Add allow list entry" open={showAddEntryModal} onclose={() => showAddEntryModal = false}>
      <div class="glass-modal-content">
        <Select
          id="app-control-entry-type"
          label="Type"
          bind:value={newEntry.type}
          options={[
            { value: 'publisher', label: 'Publisher (certificate thumbprint)' },
            { value: 'path', label: 'File path (supports wildcards)' },
            { value: 'hash', label: 'File hash (SHA-256)' },
          ]}
          help="Publisher: SHA-1 thumbprint of the code signing certificate (40 hex characters). Path: Full file system path, e.g. C:\\Program Files\\MyApp\\*.exe. Hash: SHA-256 hash of the executable file (64 hex characters)."
        />

        <Input
          id="app-control-entry-value"
          label="Value"
          bind:value={newEntry.value}
          placeholder={newEntry.type === 'publisher' ? '40 character certificate thumbprint' : newEntry.type === 'path' ? 'C:\\Path\\To\\App.exe' : '64 character SHA-256 hash'}
          maxlength={newEntry.type === 'publisher' ? 40 : newEntry.type === 'hash' ? 64 : 512}
          pattern={newEntry.type === 'publisher' ? '^[0-9a-fA-F]{40}$' : newEntry.type === 'hash' ? '^[0-9a-fA-F]{64}$' : ''}
        />

        <Input
          id="app-control-entry-name"
          label="Friendly name (optional)"
          bind:value={newEntry.friendly_name}
          placeholder="My Application"
        />

        <div class="glass-modal-actions">
          <Button variant="secondary" onclick={() => showAddEntryModal = false}>Cancel</Button>
          <Button onclick={addEntry} disabled={addingEntry || !newEntry.value.trim()}>{addingEntry ? 'Adding...' : 'Add'}</Button>
        </div>
      </div>
    </Modal>
  {/if}

  {#if showStepUpModal}
    <Modal title="Passkey confirmation required" open={showStepUpModal} onclose={() => { showStepUpModal = false; pendingModeChange = null; }}>
      <div class="glass-modal-content">
        <p>Enabling enforce mode requires a passkey confirmation. This ensures that only authorized administrators can activate application blocking.</p>
        <p class="glass-muted">You are about to enable <strong>Enforce</strong> mode for the active policy template.</p>
        <Button onclick={() => performPasskeyStepUp('app_control.enable_enforce', { template_id: settings?.template_id, mode: 'enforce' }).then(handleStepUpComplete).catch(() => {})} disabled={saving}>
          Confirm with passkey
        </Button>
        <Button variant="secondary" onclick={() => { showStepUpModal = false; pendingModeChange = null; }}>Cancel</Button>
      </div>
    </Modal>
  {/if}
{/if}

<style>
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
  .glass-mode-selector {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-2);
    margin-top: var(--glass-space-4);
  }
  .glass-mode-option {
    display: flex;
    align-items: center;
    gap: var(--glass-space-3);
    padding: var(--glass-space-3);
    border-radius: var(--glass-radius-md);
    cursor: pointer;
  }
  .glass-mode-option:hover {
    background: var(--glass-surface-fill-hover);
  }
  .glass-mode-option.active {
    background: var(--glass-surface-fill-active);
    border: 1px solid transparent;
    background-image: var(--glass-border-strong);
    background-origin: border-box;
  }
  .glass-mode-option input[type="radio"] {
    accent-color: var(--glass-aurora-teal);
  }
  .glass-mode-option-content {
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .glass-mode-option-content strong {
    font-size: var(--glass-type-base);
    color: var(--glass-text-primary);
  }
  .glass-mode-option-content .glass-muted {
    font-size: var(--glass-type-xs);
  }
  .glass-audit-period {
    margin-top: var(--glass-space-4);
    padding: var(--glass-space-3);
    border-radius: var(--glass-radius-sm);
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    background: var(--glass-surface-fill);
    backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    -webkit-backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
  }
  .glass-card-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: var(--glass-space-4);
  }
  .glass-card-title {
    margin: 0;
    font-size: var(--glass-type-md);
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-primary);
  }
  .glass-modal-content {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-4);
  }
  .glass-modal-actions {
    display: flex;
    justify-content: flex-end;
    gap: var(--glass-space-2);
    margin-top: var(--glass-space-2);
  }
</style>
