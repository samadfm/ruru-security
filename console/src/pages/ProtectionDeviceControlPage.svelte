<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import {
    Button,
    Card,
    PageHeader,
    LoadError,
    Skeleton,
    InfoTip,
    StatusPill,
    Select,
    Textarea,
    Input,
    Table,
  } from '../lib/ui';
  import help from '../lib/help/protection-device-control';
  import {
    ruruApi,
    type ApiClient,
    type ApiPolicyTemplate,
    type ApiClientPolicyAssignment,
    type ApiUSBException,
    type ApiDevice,
  } from '../lib/api';
  interface Props {
    client: ApiClient;
  }

  let { client }: Props = $props();

  let policyAssignment = $state<ApiClientPolicyAssignment | null>(null);
  let template = $state<ApiPolicyTemplate | null>(null);
  let usbExceptions = $state<ApiUSBException[]>([]);
  let devices = $state<ApiDevice[]>([]);
  let loading = $state(true);
  let error = $state('');
  let errorStatus = $state<number | null>(null);

  // Exception form state
  let showExceptionForm = $state(false);
  let exceptionMode = $state<'allow' | 'read_only'>('read_only');
  let exceptionDeviceId = $state('');
  let exceptionReason = $state('');
  let exceptionCompensatingControl = $state('');
  let exceptionExpiresDays = $state('7');
  let exceptionSubmitting = $state(false);
  let exceptionError = $state('');

  const usbModeLabels: Record<string, string> = {
    allow: 'Allow (full access)',
    read_only: 'Read only (can read, cannot write)',
    block: 'Block (no access)',
  };

  const usbModeDescriptions: Record<string, string> = {
    allow: 'USB drives, phones, and cameras have full read and write access.',
    read_only: 'USB devices can be read but not written to. Uses Windows RemovableStorageDevices policy.',
    block: 'All removable storage access is blocked. Uses Windows DeviceInstall restrictions.',
  };

  onMount(() => {
    void load();
  });

  async function load(): Promise<void> {
    loading = true;
    error = '';
    try {
      const [assignmentRes, exceptionsRes, devicesRes] = await Promise.all([
        ruruApi.getClientPolicyAssignment(client.id),
        ruruApi.listUSBExceptions(client.id),
        ruruApi.listDevices(client.id),
      ]);
      if (assignmentRes.assigned && assignmentRes.assignment) {
        policyAssignment = assignmentRes.assignment;
        try {
          const version = await ruruApi.getPolicyTemplateVersion(policyAssignment.template_id, policyAssignment.template_version);
          template = {
            id: version.template_id,
            tenant_id: version.tenant_id,
            name: '',
            description: '',
            is_builtin: false,
            created_by: version.created_by ?? '',
            created_at: version.created_at ?? '',
            updated_at: '',
            version: version.version,
            settings: version.settings_json,
          };
        } catch {
          template = null;
        }
      }
      usbExceptions = exceptionsRes.exceptions || [];
      devices = devicesRes.devices || [];
    } catch (err) {
      const e = err as Error & { status?: number };
      error = e instanceof Error ? e.message : 'Could not load device control settings.';
      errorStatus = e.status ?? null;
    } finally {
      loading = false;
    }
  }

  function getTemplateUsbMode(): string {
    if (!template?.settings) return 'Not configured';
    const usb = template.settings.usb as { managed?: boolean; mode?: string } | undefined;
    if (!usb?.managed || !usb.mode) return 'Not managed';
    return usbModeLabels[usb.mode] ?? usb.mode;
  }

  function getTemplateUsbDescription(): string {
    if (!template?.settings) return '';
    const usb = template.settings.usb as { managed?: boolean; mode?: string } | undefined;
    if (!usb?.managed || !usb.mode) return 'USB control is not managed by policy.';
    return usbModeDescriptions[usb.mode] ?? '';
  }

  function formatDate(dateStr: string): string {
    return new Date(dateStr).toLocaleString();
  }

  function getDeviceHostname(deviceId: string): string {
    const device = devices.find(d => d.id === deviceId);
    return device?.hostname ?? deviceId;
  }

  function getExceptionScope(exception: ApiUSBException): string {
    return exception.device_id ? `Device: ${getDeviceHostname(exception.device_id)}` : 'Entire client';
  }

  function exceptionDaysValue(): number {
    const days = parseInt(exceptionExpiresDays, 10);
    return Number.isFinite(days) ? days : 7;
  }

  async function submitException(): Promise<void> {
    exceptionError = '';
    exceptionSubmitting = true;
    try {
      const days = exceptionDaysValue();
      if (exceptionReason.trim().length < 20) {
        exceptionError = 'Reason must be at least 20 characters.';
        return;
      }
      if (exceptionReason.trim().length > 1000) {
        exceptionError = 'Reason must be at most 1000 characters.';
        return;
      }
      if (exceptionCompensatingControl.trim().length > 1000) {
        exceptionError = 'Compensating control must be at most 1000 characters.';
        return;
      }
      if (days < 1 || days > 90) {
        exceptionError = 'Expiry must be between 1 and 90 days.';
        return;
      }

      await ruruApi.createUSBException({
        client_id: client.id,
        device_id: exceptionDeviceId || undefined,
        mode: exceptionMode,
        reason: exceptionReason.trim(),
        compensating_control: exceptionCompensatingControl.trim() || undefined,
        expires_days: days,
      });

      // Reset form
      showExceptionForm = false;
      exceptionMode = 'read_only';
      exceptionDeviceId = '';
      exceptionReason = '';
      exceptionCompensatingControl = '';
      exceptionExpiresDays = '7';

      // Reload exceptions
      const exceptionsRes = await ruruApi.listUSBExceptions(client.id);
      usbExceptions = exceptionsRes.exceptions || [];
    } catch (err) {
      exceptionError = err instanceof Error ? err.message : 'Failed to create exception.';
    } finally {
      exceptionSubmitting = false;
    }
  }

  async function revokeException(exceptionId: string): Promise<void> {
    try {
      await ruruApi.revokeUSBException(client.id, exceptionId);
      const exceptionsRes = await ruruApi.listUSBExceptions(client.id);
      usbExceptions = exceptionsRes.exceptions || [];
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to revoke exception.';
    }
  }

</script>

{#if loading}
  <PageHeader title="Device control" detail="Removable storage settings from the active policy template." {help} />
  <div class="glass-settings-skeleton">
    <Card><Skeleton lines={3} label="Loading policy assignment" /></Card>
    <Card><Skeleton lines={2} label="Loading exceptions" /></Card>
    <Card><Skeleton lines={2} label="Loading devices" /></Card>
  </div>
{:else if error}
  <PageHeader title="Device control" detail="Removable storage settings from the active policy template." {help} />
  <Card><LoadError status={errorStatus} message={error} onRetry={load} /></Card>
{:else}
  <PageHeader title="Device control" detail="Removable storage settings from the active policy template." {help} />

  <Card heading="Active template" subheading={template?.name ?? 'No template assigned'}>
    <div class="glass-policy-meta">
      {template ? `Version ${template.version} • ${template.description}` : 'Assign a policy template to manage device control settings.'}
    </div>
  </Card>

  <Card heading="How it works">
    <div class="glass-info-notice">
      <p><strong>How it works:</strong> Device control uses Windows Device Installation restrictions to control removable storage (USB drives, phones, cameras). It does not disable the USBSTOR driver.</p>
      <p><strong>Modes:</strong> Allow (full access), Read only (can read, cannot write), Block (no access).</p>
      <p><strong>Time limited exceptions:</strong> Temporary access for specific devices or users. Requires passkey approval. Maximum duration is 90 days.</p>
      <p class="glass-muted">The agent reports per device state: Applied, Pending, Not effective, Managed by Group Policy, Blocked by Tamper Protection, Changed on device, or Failed.</p>
    </div>
  </Card>

  <Card>
    <div class="glass-setting-header">
      <div class="glass-setting-info">
        <label class="glass-setting-label">
          Removable storage mode
          <InfoTip text="Controls USB drives, phones, cameras. Allow: full access. Read only: can read but not write. Block: no access. Uses Windows Device Installation restrictions (does not disable USBSTOR driver)." />
        </label>
        <p class="glass-setting-value">{getTemplateUsbMode()}</p>
      </div>
    </div>
    {#if getTemplateUsbDescription()}
      <p class="glass-muted glass-setting-description">{getTemplateUsbDescription()}</p>
    {/if}
  </Card>

  <div class="glass-actions-bar">
    <Button variant="primary" onclick={() => { showExceptionForm = true; }}>
      Add time-limited exception
    </Button>
  </div>

  {#if showExceptionForm}
    <Card>
      <h3 class="glass-form-heading">Create time-limited USB exception</h3>
      <div class="glass-form">
        <div class="glass-form-row">
          <Select
            id="exception-mode"
            label="Exception mode"
            options={[
              { value: 'allow', label: 'Allow (full access)' },
              { value: 'read_only', label: 'Read only (can read, cannot write)' },
            ]}
            bind:value={exceptionMode}
            help="Allow: full read/write access. Read only: can read but not write to removable storage."
          />
        </div>
        <div class="glass-form-row">
          <Select
            id="exception-scope"
            label="Scope"
            options={[
              { value: '', label: 'Entire client (all devices)' },
              ...devices.map((d) => ({ value: d.id, label: `Device: ${d.hostname ?? d.id}` })),
            ]}
            bind:value={exceptionDeviceId}
            help="Apply to the entire client or a specific device."
          />
        </div>
        <div class="glass-form-row glass-form-row--full">
          <Textarea
            id="exception-reason"
            label="Reason (required)"
            bind:value={exceptionReason}
            placeholder="Explain why this USB exception is required..."
            rows={3}
            help="Explain why this exception is needed. Minimum 20 characters, maximum 1000."
          />
          <p class="glass-form-hint">{exceptionReason.length}/1000 characters</p>
        </div>
        <div class="glass-form-row glass-form-row--full">
          <Textarea
            id="exception-compensating"
            label="Compensating control (optional)"
            bind:value={exceptionCompensatingControl}
            placeholder="Describe compensating controls..."
            rows={2}
            help="Describe any alternative controls in place (e.g. encrypted USB drives, DLP monitoring). Maximum 1000 characters."
          />
          <p class="glass-form-hint">{exceptionCompensatingControl.length}/1000 characters</p>
        </div>
        <div class="glass-form-row">
          <Input
            id="exception-expires"
            label="Expires in (days)"
            type="number"
            min="1"
            max="90"
            bind:value={exceptionExpiresDays}
            help="Maximum 90 days. The exception will automatically expire and revert to the policy setting."
          />
        </div>
      </div>
      {#if exceptionError}
        <p class="glass-form-error">{exceptionError}</p>
      {/if}
      <div class="glass-form-actions">
        <Button variant="secondary" onclick={() => { showExceptionForm = false; }}>Cancel</Button>
        <Button variant="primary" onclick={submitException} disabled={exceptionSubmitting}>
          {exceptionSubmitting ? 'Creating...' : 'Create exception (requires passkey)'}
        </Button>
      </div>
    </Card>
  {/if}

  <Card heading="Active exceptions">
    <p class="glass-muted">Time limited exceptions currently active for this client.</p>
    {#if usbExceptions.length === 0}
      <div class="glass-device-state-notice">
        <p>No active exceptions.</p>
      </div>
    {:else}
      <Table
        columns={[
          { key: 'mode', label: 'Mode', sortable: false },
          { key: 'scope', label: 'Scope', sortable: false },
          { key: 'reason', label: 'Reason', sortable: false },
          { key: 'expires', label: 'Expires', sortable: false, nowrap: true },
          { key: 'created_by', label: 'Created by', sortable: false },
          { key: 'actions', label: '', sortable: false },
        ]}
        rows={usbExceptions.map((e) => ({
          id: e.id,
          mode: e.mode === 'allow' ? 'Allow' : 'Read only',
          modeTone: e.mode === 'allow' ? 'warning' : 'info',
          scope: getExceptionScope(e),
          reason: e.reason,
          expires: formatDate(e.expires_at),
          created_by: e.created_by,
        }))}
        caption="Active USB exceptions with mode, scope, reason, expiry, creator, and actions"
      >
        {#snippet cell(row, col)}
          {#if col === 'mode'}
            <StatusPill tone={row.mode === 'Allow' ? 'warning' : 'info'}>{row.mode}</StatusPill>
          {:else if col === 'actions'}
            <Button variant="secondary" onclick={() => revokeException(String(row.id))}>Revoke</Button>
          {:else if col === 'reason'}
            <span class="glass-reason-cell">{row.reason}</span>
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
    {/if}
  </Card>

  <Card heading="Per device state">
    <p class="glass-muted">Shows the actual state of device control on each device.</p>
    {#if devices.length === 0}
      <div class="glass-device-state-notice">
        <p>No devices enrolled in this client.</p>
      </div>
    {:else}
      <Table
        columns={[
          { key: 'device', label: 'Device', sortable: false },
          { key: 'status', label: 'Status', sortable: false, nowrap: true },
          { key: 'usb_mode', label: 'USB mode (effective)', sortable: false },
          { key: 'exception', label: 'Active exception', sortable: false },
        ]}
        rows={devices.map((device) => ({
          id: device.id,
          device: device.hostname,
          status: device.status,
          statusTone: device.online ? 'good' : 'info',
          usb_mode: getTemplateUsbMode(),
          exception: usbExceptions.some((e) => e.device_id === device.id || !e.device_id) ? 'Exception active' : 'Policy default',
        }))}
        caption="Per device USB control state with device, status, USB mode, and active exception"
      >
        {#snippet cell(row, col)}
          {#if col === 'status'}
            <StatusPill tone={row.statusTone === 'good' ? 'good' : 'info'}>{row.status}</StatusPill>
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
    {/if}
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
  .glass-actions-bar {
    margin: var(--glass-space-4) 0;
  }
  .glass-muted {
    color: var(--glass-text-muted);
    font-size: var(--glass-type-sm);
  }
  .glass-form-heading {
    margin: 0 0 var(--glass-space-4);
    font-size: var(--glass-type-lg);
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-primary);
  }
  .glass-form {
    display: grid;
    gap: var(--glass-space-5);
  }
  .glass-form-row {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    gap: var(--glass-space-2);
  }
  .glass-form-row--full {
    grid-column: 1 / -1;
  }
  .glass-form-hint {
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
    margin: var(--glass-space-1) 0 0;
  }
  .glass-form-error {
    color: var(--glass-status-danger);
    font-size: var(--glass-type-xs);
    margin: var(--glass-space-2) 0 0;
  }
  .glass-form-actions {
    display: flex;
    justify-content: flex-end;
    gap: var(--glass-space-2);
    padding-top: var(--glass-space-3);
    border-top: 1px solid rgba(255, 255, 255, 0.08);
  }
  .glass-reason-cell {
    max-width: 300px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-size: var(--glass-type-xs);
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
  .glass-muted {
    margin: 0;
  }
  .glass-setting-header {
    display: flex;
    gap: var(--glass-space-3);
    align-items: flex-start;
    margin-top: var(--glass-space-4);
  }
  .glass-setting-info {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-1);
  }
  .glass-setting-label {
    font-size: var(--glass-type-sm);
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-primary);
  }
  .glass-setting-value {
    font-size: var(--glass-type-base);
    color: var(--glass-text-primary);
  }
  .glass-setting-description {
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
    margin-top: var(--glass-space-1);
  }
</style>
