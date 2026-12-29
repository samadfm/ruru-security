<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { ruruApi, type ApiClientRecipient } from '../../lib/api';
  import { Button, Badge, Card, EmptyState, Input, Modal, Select } from '../../lib/ui';
  import type { AuthMeResponse } from '../../lib/api';

  interface Props {
    clientId: string;
    currentAdmin: AuthMeResponse['admin'] | null;
    onSaved: () => Promise<void>;
  }

  let { clientId, currentAdmin, onSaved }: Props = $props();

  const canManage = $derived(
    currentAdmin?.role === 'owner' || currentAdmin?.role === 'msp_admin' || currentAdmin?.role === 'client_admin'
  );

  const ALERT_CATEGORIES = [
    { value: 'all', label: 'All alerts' },
    { value: 'detections', label: 'Threat detections' },
    { value: 'enrollment', label: 'Device enrollment' },
    { value: 'health', label: 'Health checks' },
    { value: 'patches', label: 'Pending patches' },
    { value: 'offline', label: 'Device offline' },
  ];

  const REPORT_TYPES = [
    { value: 'weekly_summary', label: 'Weekly summary' },
    { value: 'monthly_executive', label: 'Monthly executive' },
    { value: 'health_audit', label: 'Health audit' },
  ];

  const SEVERITIES = [
    { value: 'low', label: 'Low' },
    { value: 'medium', label: 'Medium' },
    { value: 'high', label: 'High' },
    { value: 'critical', label: 'Critical' },
  ];

  let recipients = $state<ApiClientRecipient[]>([]);
  let loading = $state(true);
  let err = $state('');

  let adding = $state(false);
  let newName = $state('');
  let newEmail = $state('');
  let newAlertCategories = $state<string[]>(['all']);
  let newReportTypes = $state<string[]>([]);
  let newMinSeverity = $state('high');
  let addErr = $state('');

  let editingId = $state<string | null>(null);
  let editName = $state('');
  let editEmail = $state('');
  let editAlertCategories = $state<string[]>([]);
  let editReportTypes = $state<string[]>([]);
  let editMinSeverity = $state('high');

  let deletingId = $state<string | null>(null);
  let deleteLoading = $state(false);
  let deleteErr = $state('');

  let notice = $state('');

  async function loadRecipients(): Promise<void> {
    loading = true;
    err = '';
    try {
      const res = await ruruApi.listClientRecipients(clientId);
      recipients = res.recipients ?? [];
    } catch (e) {
      err = e instanceof Error ? e.message : 'Failed to load recipients.';
    } finally {
      loading = false;
    }
  }

  function validateEmail(email: string): boolean {
    const re = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    return re.test(email);
  }

  function hasAtLeastOneCategoryOrReport(cats: string[], reports: string[]): boolean {
    return cats.length > 0 || reports.length > 0;
  }

  function severityTone(severity: string): 'protected' | 'warning' | 'danger' | 'info' {
    if (severity === 'critical') return 'danger';
    if (severity === 'high') return 'danger';
    if (severity === 'medium') return 'warning';
    return 'info';
  }

  async function handleAdd(e: SubmitEvent): Promise<void> {
    e.preventDefault();
    if (!canManage) return;

    const errors: string[] = [];
    if (!newName.trim()) errors.push('Name is required.');
    if (newName.length > 128) errors.push('Name must be at most 128 characters.');
    if (!newEmail.trim()) errors.push('Email is required.');
    if (newEmail.length > 254) errors.push('Email must be at most 254 characters.');
    else if (!validateEmail(newEmail)) errors.push('Email is invalid.');
    if (newAlertCategories.length > 16) errors.push('Alert categories must be at most 16.');
    if (newReportTypes.length > 16) errors.push('Report types must be at most 16.');
    if (!hasAtLeastOneCategoryOrReport(newAlertCategories, newReportTypes)) errors.push('Select at least one alert category or report type.');

    if (errors.length > 0) {
      addErr = errors.join(' ');
      return;
    }

    adding = true;
    addErr = '';
    try {
      await ruruApi.createClientRecipient(clientId, {
        name: newName.trim(),
        email: newEmail.trim(),
        alert_categories: newAlertCategories,
        report_types: newReportTypes,
        min_severity: newMinSeverity,
      });
      newName = '';
      newEmail = '';
      newAlertCategories = ['all'];
      newReportTypes = [];
      newMinSeverity = 'high';
      adding = false;
      notice = 'Recipient added.';
      await onSaved();
      await loadRecipients();
    } catch (e) {
      addErr = e instanceof Error ? e.message : 'Could not add recipient.';
      adding = false;
    }
  }

  function startEdit(recipient: ApiClientRecipient): void {
    editingId = recipient.id;
    editName = recipient.name;
    editEmail = recipient.email;
    editAlertCategories = [...recipient.alert_categories];
    editReportTypes = [...recipient.report_types];
    editMinSeverity = recipient.min_severity;
  }

  async function handleEdit(recipient: ApiClientRecipient, e: SubmitEvent): Promise<void> {
    e.preventDefault();

    const errors: string[] = [];
    if (!editName.trim()) errors.push('Name is required.');
    if (editName.length > 128) errors.push('Name must be at most 128 characters.');
    if (!editEmail.trim()) errors.push('Email is required.');
    if (editEmail.length > 254) errors.push('Email must be at most 254 characters.');
    else if (!validateEmail(editEmail)) errors.push('Email is invalid.');
    if (editAlertCategories.length > 16) errors.push('Alert categories must be at most 16.');
    if (editReportTypes.length > 16) errors.push('Report types must be at most 16.');
    if (!hasAtLeastOneCategoryOrReport(editAlertCategories, editReportTypes)) errors.push('Select at least one alert category or report type.');

    if (errors.length > 0) {
      editErr = errors.join(' ');
      return;
    }

    try {
      await ruruApi.updateClientRecipient(clientId, recipient.id, {
        name: editName.trim(),
        email: editEmail.trim(),
        alert_categories: editAlertCategories,
        report_types: editReportTypes,
        min_severity: editMinSeverity,
      });
      editingId = null;
      notice = 'Recipient updated.';
      await onSaved();
      await loadRecipients();
    } catch (e) {
      editErr = e instanceof Error ? e.message : 'Could not update recipient.';
    }
  }

  function saveEdit(recipient: ApiClientRecipient): void {
    void handleEdit(recipient, { preventDefault: () => {} } as unknown as SubmitEvent);
  }

  function confirmDelete(recipient: ApiClientRecipient): void {
    deletingId = recipient.id;
    deleteErr = '';
  }

  async function handleDelete(recipient: ApiClientRecipient): Promise<void> {
    if (!deletingId) return;
    deleteLoading = true;
    deleteErr = '';
    try {
      await ruruApi.deleteClientRecipient(clientId, recipient.id);
      deletingId = null;
      notice = 'Recipient removed.';
      await onSaved();
      await loadRecipients();
    } catch (e) {
      deleteErr = e instanceof Error ? e.message : 'Could not remove recipient.';
    } finally {
      deleteLoading = false;
    }
  }

  $effect(() => {
    loadRecipients();
  });

  let editErr = $state('');
</script>

<Card heading="Alerts and reports">
  <p class="card-desc">People who receive alerts and scheduled reports for your Company. Each recipient chooses which alert categories and report types they want, and the minimum severity for alerts.</p>

  {#if notice}
    <div class="glass-notice glass-notice--success" role="status">{notice}</div>
  {/if}
  {#if err}
    <div class="glass-notice glass-notice--warning" role="alert">{err}</div>
  {/if}

  {#if loading}
    <div class="glass-notice" role="status">Loading recipients...</div>
  {:else if recipients.length === 0}
    <EmptyState title="No recipients yet" detail="Add a recipient to start sending alerts and reports.">
      {#snippet action()}
        <Button onclick={() => adding = true}>Add first recipient</Button>
      {/snippet}
    </EmptyState>
  {:else}
    <div class="glass-table-wrap">
      <table class="glass-table">
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">Email</th>
            <th scope="col">Alerts</th>
            <th scope="col">Reports</th>
            <th scope="col">Lowest alert priority</th>
            <th scope="col">Actions</th>
          </tr>
        </thead>
        <tbody>
          {#each recipients as recipient (recipient.id)}
            {#if editingId === recipient.id}
              <tr class="editing-row">
                <td>
                  <input type="text" class="glass-input" bind:value={editName} maxlength={128} />
                </td>
                <td>
                  <input type="email" class="glass-input" bind:value={editEmail} maxlength={254} />
                </td>
                <td>
                  <div class="glass-checkbox-group">
                    {#each ALERT_CATEGORIES as cat (cat.value)}
                      <label class="glass-checkbox-label">
                        <input type="checkbox" bind:group={editAlertCategories} value={cat.value} />
                        <span>{cat.label}</span>
                      </label>
                    {/each}
                  </div>
                </td>
                <td>
                  <div class="glass-checkbox-group">
                    {#each REPORT_TYPES as type (type.value)}
                      <label class="glass-checkbox-label">
                        <input type="checkbox" bind:group={editReportTypes} value={type.value} />
                        <span>{type.label}</span>
                      </label>
                    {/each}
                  </div>
                </td>
                <td>
                  <Select
                    id={`edit-severity-${recipient.id}`}
                    label="Lowest alert priority to send"
                    options={SEVERITIES}
                    bind:value={editMinSeverity}
                  />
                </td>
                <td>
                  <div class="glass-action-buttons">
                    <Button variant="secondary" size="sm" onclick={() => { editingId = null; }}>Cancel</Button>
                    <Button variant="primary" size="sm" onclick={() => void saveEdit(recipient)}>Save</Button>
                  </div>
                </td>
              </tr>
            {:else}
              <tr>
                <td><strong>{recipient.name}</strong></td>
                <td>{recipient.email}</td>
                <td>
                  {#if recipient.alert_categories.length === 0}
                    <span class="glass-muted">None</span>
                  {:else}
                    {#each recipient.alert_categories as cat (cat)}
                      <Badge>{ALERT_CATEGORIES.find(c => c.value === cat)?.label || cat}</Badge>
                    {/each}
                  {/if}
                </td>
                <td>
                  {#if recipient.report_types.length === 0}
                    <span class="glass-muted">None</span>
                  {:else}
                    {#each recipient.report_types as type (type)}
                      <Badge>{REPORT_TYPES.find(c => c.value === type)?.label || type}</Badge>
                    {/each}
                  {/if}
                </td>
                <td>
                  <Badge tone={severityTone(recipient.min_severity)}>{recipient.min_severity}</Badge>
                </td>
                <td>
                  <div class="glass-action-buttons">
                    {#if canManage}
                      <Button variant="ghost" size="sm" onclick={() => startEdit(recipient)}>Edit</Button>
                      <Button variant="danger" size="sm" onclick={() => confirmDelete(recipient)}>Remove</Button>
                    {/if}
                  </div>
                </td>
              </tr>
            {/if}
          {/each}
        </tbody>
      </table>
    </div>
  {/if}

  {#if canManage}
    <form onsubmit={handleAdd} class="glass-add-form">
      <h4 class="glass-add-heading">Add a recipient</h4>
      <div class="glass-form">
        <div class="glass-form-row">
          <Input
            id="new-recipient-name"
            label="Name"
            tip="Display name for this recipient."
            required
            bind:value={newName}
            disabled={adding}
            maxlength={128}
          />
        </div>
        <div class="glass-form-row">
          <Input
            id="new-recipient-email"
            label="Email address"
            type="email"
            tip="Email address where alerts and reports will be sent."
            help="Alerts and reports are sent to this address, e.g. admin@example.com."
            required
            bind:value={newEmail}
            disabled={adding}
            maxlength={254}
          />
        </div>
        <div class="glass-form-row">
          <span class="glass-field-label">Alert categories</span>
          <div class="glass-checkbox-group">
            {#each ALERT_CATEGORIES as cat (cat.value)}
              <label class="glass-checkbox-label">
                <input type="checkbox" bind:group={newAlertCategories} value={cat.value} disabled={adding} />
                <span>{cat.label}</span>
              </label>
            {/each}
          </div>
        </div>
        <div class="glass-form-row">
          <span class="glass-field-label">Report types</span>
          <div class="glass-checkbox-group">
            {#each REPORT_TYPES as type (type.value)}
              <label class="glass-checkbox-label">
                <input type="checkbox" bind:group={newReportTypes} value={type.value} disabled={adding} />
                <span>{type.label}</span>
              </label>
            {/each}
          </div>
        </div>
        <div class="glass-form-row">
          <Select
            id="new-recipient-severity"
            label="Lowest alert priority to send"
            options={SEVERITIES}
            bind:value={newMinSeverity}
            disabled={adding}
            help="Only alerts at this level or higher are sent, e.g. High."
          />
        </div>
      </div>
      <div class="glass-action-row">
        <Button type="submit" loading={adding}>{adding ? 'Adding...' : 'Add recipient'}</Button>
      </div>
      {#if addErr}
        <div class="glass-notice glass-notice--warning" role="alert">{addErr}</div>
      {/if}
      {#if editErr}
        <div class="glass-notice glass-notice--warning" role="alert">{editErr}</div>
      {/if}
    </form>
  {/if}

  <Modal open={!!deletingId} title="Remove recipient" onclose={() => { deletingId = null; deleteErr = ''; }}>
    <p>Remove this recipient? They will no longer receive alerts or reports for your Company.</p>
    {#if deleteErr}
      <div class="glass-notice glass-notice--warning" role="alert">{deleteErr}</div>
    {/if}
    <div class="glass-action-row">
      <Button variant="secondary" onclick={() => { deletingId = null; deleteErr = ''; }}>Cancel</Button>
      <Button variant="danger" loading={deleteLoading} onclick={() => { const r = recipients.find(x => x.id === deletingId); if (r) handleDelete(r); }}>
        {deleteLoading ? 'Removing...' : 'Remove recipient'}
      </Button>
    </div>
  </Modal>
</Card>

<style>
  .card-desc {
    color: var(--glass-text-secondary);
    margin-bottom: var(--glass-space-4);
    font-size: var(--glass-type-sm);
  }
  .glass-checkbox-group {
    display: flex;
    flex-wrap: wrap;
    gap: var(--glass-space-3);
  }
  .glass-checkbox-label {
    display: flex;
    align-items: center;
    gap: var(--glass-space-1);
    font-size: var(--glass-type-sm);
    cursor: pointer;
  }
  .glass-table-wrap {
    overflow-x: auto;
    margin-bottom: var(--glass-space-5);
  }
  .editing-row {
    background: var(--glass-surface-fill-dense);
  }
  .glass-action-buttons {
    display: flex;
    gap: var(--glass-space-2);
    flex-wrap: wrap;
  }
  .glass-muted {
    color: var(--glass-text-muted);
    font-style: italic;
  }
  .glass-add-form {
    border-top: 1px solid rgba(255, 255, 255, 0.1);
    padding-top: var(--glass-space-5);
  }
  .glass-add-heading {
    margin: 0 0 var(--glass-space-3);
    font-size: var(--glass-type-md);
  }
  .glass-form {
    display: grid;
    gap: var(--glass-space-4);
  }
  .glass-form-row {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: var(--glass-space-3) var(--glass-space-4);
    align-items: center;
  }
  .glass-field-label {
    font-size: var(--glass-type-sm);
    font-weight: var(--glass-weight-medium);
    color: var(--glass-text-secondary);
  }
  .glass-action-row {
    display: flex;
    gap: var(--glass-space-3);
    margin-top: var(--glass-space-4);
  }
</style>
