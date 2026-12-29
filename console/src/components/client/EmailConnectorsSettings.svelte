<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { ruruApi, type ApiEmailConnector, type EmailConnectorType } from '../../lib/api';
  import { Button, Card, Input, Select, InfoTip, Modal, StatusPill } from '../../lib/ui';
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

  let connectors = $state<ApiEmailConnector[]>([]);
  let loading = $state(true);
  let err = $state('');
  let createdSecretLast4 = $state('');

  // Create form
  let showCreateModal = $state(false);
  let newConnectorType = $state<EmailConnectorType>('microsoft365');
  let newConnectorName = $state('');
  let newConnectorAppId = $state('');
  let newConnectorSecret = $state('');
  let newConnectorEnabled = $state(true);
  let creatingConnector = $state(false);
  let createConnectorErr = $state('');

  // Update form
  let showUpdateModal = $state(false);
  let editConnector = $state<ApiEmailConnector | null>(null);
  let editName = $state('');
  let editAppId = $state('');
  let editSecret = $state('');
  let editEnabled = $state(false);
  let updatingConnector = $state(false);
  let updateConnectorErr = $state('');

  // Test
  let testingConnectorId = $state<string | null>(null);
  let testResult = $state<{ ok: boolean; result: string } | null>(null);
  let testing = $state(false);

  const connectorTypeOptions = [
    { value: 'microsoft365', label: 'Microsoft 365 (Graph)' },
    { value: 'cpanel', label: 'cPanel / WHM' },
  ];

  async function loadData(): Promise<void> {
    loading = true;
    err = '';
    try {
      const res = await ruruApi.listEmailConnectors(clientId);
      connectors = res.connectors ?? [];
    } catch (e) {
      err = e instanceof Error ? e.message : 'Failed to load email connectors.';
    } finally {
      loading = false;
    }
  }

  function maskSecret(last4: string | undefined): string {
    if (!last4) return '—';
    return '*'.repeat(12) + last4;
  }

  async function handleCreateConnector(): Promise<void> {
    if (!newConnectorName.trim()) {
      createConnectorErr = 'Connector name is required.';
      return;
    }
    if (!newConnectorSecret.trim()) {
      createConnectorErr = 'Secret is required (client secret for M365, API token for cPanel).';
      return;
    }

    creatingConnector = true;
    createConnectorErr = '';
    try {
      const created = await ruruApi.createEmailConnector(clientId, {
        connector_type: newConnectorType,
        name: newConnectorName.trim(),
        app_id: newConnectorAppId.trim() || undefined,
        secret: newConnectorSecret.trim(),
        enabled: newConnectorEnabled,
      });
      createdSecretLast4 = created.secret_last4 ?? '';
      showCreateModal = false;
      newConnectorName = '';
      newConnectorAppId = '';
      newConnectorSecret = '';
      newConnectorEnabled = true;
      await loadData();
      await onSaved();
    } catch (e) {
      createConnectorErr = e instanceof Error ? e.message : 'Could not create connector.';
    } finally {
      creatingConnector = false;
    }
  }

  async function handleUpdateConnector(): Promise<void> {
    if (!editConnector) return;
    if (!editName.trim()) {
      updateConnectorErr = 'Connector name is required.';
      return;
    }

    updatingConnector = true;
    updateConnectorErr = '';
    try {
      const updates: Record<string, unknown> = {};
      if (editName.trim() !== editConnector.name) updates.name = editName.trim();
      if (editAppId.trim() !== (editConnector.app_id || '')) updates.app_id = editAppId.trim() || undefined;
      if (editSecret.trim()) updates.secret = editSecret.trim();
      if (editEnabled !== editConnector.enabled) updates.enabled = editEnabled;

      await ruruApi.updateEmailConnector(clientId, editConnector.id, updates);
      showUpdateModal = false;
      editConnector = null;
      editName = '';
      editAppId = '';
      editSecret = '';
      editEnabled = false;
      await loadData();
      await onSaved();
    } catch (e) {
      updateConnectorErr = e instanceof Error ? e.message : 'Could not update connector.';
    } finally {
      updatingConnector = false;
    }
  }

  async function handleDeleteConnector(connector: ApiEmailConnector): Promise<void> {
    if (!confirm(`Delete email connector "${connector.name}"? This cannot be undone.`)) return;
    try {
      await ruruApi.deleteEmailConnector(clientId, connector.id);
      await loadData();
      await onSaved();
    } catch (e) {
      alert(e instanceof Error ? e.message : 'Could not delete connector.');
    }
  }

  async function handleTestConnector(connector: ApiEmailConnector): Promise<void> {
    testingConnectorId = connector.id;
    testResult = null;
    testing = true;
    try {
      const res = await ruruApi.testEmailConnector(clientId, connector.id);
      testResult = res;
    } catch (e) {
      testResult = { ok: false, result: e instanceof Error ? e.message : 'Test failed.' };
    } finally {
      testing = false;
    }
  }

  function getConnectorTypeLabel(type: EmailConnectorType): string {
    return type === 'microsoft365' ? 'Microsoft 365 (Graph)' : 'cPanel / WHM';
  }

  function getStatusTone(connector: ApiEmailConnector): 'protected' | 'warning' | 'info' {
    if (connector.last_test_result === 'ok') return 'protected';
    if (connector.last_test_result && connector.last_test_result !== 'not implemented') return 'warning';
    return 'info';
  }

  $effect(() => {
    loadData();
  });
</script>

<Card heading="Email connectors">
  <p class="card-desc">Read-only connection to your mail platform so Ruru can show your email security posture. No mail is sent or read by Ruru. Secrets are sealed at rest and never returned by any API.</p>

  {#if err}
    <div class="glass-notice glass-notice--warning" role="alert">{err}</div>
  {/if}

  {#if createdSecretLast4}
    <div class="glass-notice glass-notice--protected" role="status">
      Secret saved. It is never shown again. Last 4: {createdSecretLast4}
      <Button variant="ghost" size="sm" onclick={() => { createdSecretLast4 = ''; }}>Dismiss</Button>
    </div>
  {/if}

  {#if loading}
    <div class="glass-notice" role="status">Loading connectors...</div>
  {:else if connectors.length === 0}
    <div class="glass-notice glass-notice--info" role="status">
      <InfoTip text="Add a connector to start reading your mail platform security posture." />
      No email connectors configured yet. Add one to see your mail security posture.
    </div>
    {#if canManage}
      <div class="glass-action-row">
        <Button variant="secondary" onclick={() => { showCreateModal = true; }}>
          Add email connector
        </Button>
      </div>
    {/if}
  {:else}
    <div class="glass-table-wrap">
      <table class="glass-table">
        <thead>
          <tr>
            <th>Name</th>
            <th>Type</th>
            <th>App ID</th>
            <th>Secret</th>
            <th>Status</th>
            <th>Enabled</th>
            <th>Last tested</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>
          {#each connectors as connector (connector.id)}
            <tr>
              <td>{connector.name}</td>
              <td>{getConnectorTypeLabel(connector.connector_type)}</td>
              <td>{connector.app_id || '—'}</td>
              <td>
                {#if connector.has_secret}
                  {maskSecret(connector.secret_last4)}
                {:else}
                  <span style="color: var(--glass-text-muted)">Not set</span>
                {/if}
              </td>
              <td>
                <StatusPill tone={getStatusTone(connector)}>
                  {connector.last_test_result === 'ok' ? 'Connected' : connector.last_test_result === 'not implemented' ? 'Not tested' : connector.last_test_result || 'Pending'}
                </StatusPill>
              </td>
              <td>
                {#if canManage}
                  <input type="checkbox" checked={connector.enabled} disabled onchange={() => {}} />
                {:else}
                  {connector.enabled ? 'Yes' : 'No'}
                {/if}
              </td>
              <td>{connector.last_tested_at || '—'}</td>
              <td>
                <div class="glass-action-row" style="gap: var(--glass-space-2)">
                  {#if canManage}
                    <Button variant="ghost" size="sm" onclick={() => {
                      editConnector = connector;
                      editName = connector.name;
                      editAppId = connector.app_id || '';
                      editSecret = '';
                      editEnabled = connector.enabled;
                      showUpdateModal = true;
                    }}>
                      Edit
                    </Button>
                    <Button variant="ghost" size="sm" onclick={() => handleDeleteConnector(connector)}>
                      Delete
                    </Button>
                  {/if}
                  <Button variant="ghost" size="sm" disabled={testing || testingConnectorId !== null} onclick={() => handleTestConnector(connector)}>
                    {testing && testingConnectorId === connector.id ? 'Testing...' : 'Test'}
                  </Button>
                </div>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}

  {#if testResult}
    <div class="glass-notice glass-notice--{testResult.ok ? 'protected' : 'warning'}" role="status">
      {testResult.result}
      {#if canManage && testingConnectorId}
        <Button variant="secondary" size="sm" onclick={() => { testingConnectorId = null; testResult = null; }}>
          Dismiss
        </Button>
      {/if}
    </div>
  {/if}

  {#if showCreateModal}
    <Modal open={true} title="Add email connector" onclose={() => { showCreateModal = false; createConnectorErr = ''; }}>
      <form onsubmit={handleCreateConnector} class="glass-form">
        <div class="glass-form-row">
          <Select
            id="connector-type-select"
            label="Connector type"
            options={connectorTypeOptions}
            value={newConnectorType}
            onchange={(e) => { newConnectorType = (e.target as HTMLSelectElement).value as EmailConnectorType; }}
            tip="Microsoft 365 uses an Entra app registration with Graph read permissions. cPanel uses a WHM or cPanel API token."
            disabled={creatingConnector}
          />
        </div>
        <div class="glass-form-row">
          <Input
            id="new-connector-name"
            label="Name"
            tip="A friendly name for this connector, shown in the connector list."
            bind:value={newConnectorName}
            disabled={creatingConnector}
            maxlength={64}
            required
          />
        </div>
        <div class="glass-form-row">
          <Input
            id="new-connector-app-id"
            label="App ID (optional)"
            tip="Microsoft 365: the Entra app (client) ID. cPanel: the cPanel/WHM username or domain. Not a secret."
            bind:value={newConnectorAppId}
            disabled={creatingConnector}
            maxlength={128}
          />
        </div>
        <div class="glass-form-row">
          <Input
            id="new-connector-secret"
            label="Secret"
            type="password"
            tip="Microsoft 365: the Entra app client secret. cPanel: the API token. Shown once, never returned again."
            bind:value={newConnectorSecret}
            disabled={creatingConnector}
            required
          />
          <p class="owner-note">The secret is sealed at creation and never shown again. If you lose it, create a new connector.</p>
        </div>
        <div class="glass-form-row">
          <label for="connector-enabled-input">Enabled</label>
          <input
            id="connector-enabled-input"
            type="checkbox"
            bind:checked={newConnectorEnabled}
            disabled={creatingConnector}
          />
          <InfoTip text="When enabled, Ruru reads the mail platform posture. When disabled, no data is read." />
        </div>
        {#if createConnectorErr}
          <div class="glass-notice glass-notice--warning" role="alert">{createConnectorErr}</div>
        {/if}
        <div class="glass-action-row">
          <Button variant="secondary" onclick={() => { showCreateModal = false; createConnectorErr = ''; }}>Cancel</Button>
          <Button type="submit" loading={creatingConnector}>{creatingConnector ? 'Creating...' : 'Add connector'}</Button>
        </div>
      </form>
    </Modal>
  {/if}

  {#if showUpdateModal && editConnector}
    <Modal open={true} title="Edit email connector" onclose={() => { showUpdateModal = false; updateConnectorErr = ''; }}>
      <form onsubmit={handleUpdateConnector} class="glass-form">
        <input type="hidden" value={editConnector.id} />
        <div class="glass-form-row">
          <span class="glass-field__label">Type</span>
          <div class="glass-read-only-value">
            {getConnectorTypeLabel(editConnector.connector_type)}
            <InfoTip text="Connector type cannot be changed after creation." />
          </div>
        </div>
        <div class="glass-form-row">
          <Input
            id="edit-connector-name"
            label="Name"
            tip="A friendly name for this connector."
            bind:value={editName}
            disabled={updatingConnector}
            maxlength={64}
            required
          />
        </div>
        <div class="glass-form-row">
          <Input
            id="edit-connector-app-id"
            label="App ID"
            tip="Microsoft 365: the Entra app (client) ID. cPanel: the cPanel/WHM username or domain."
            bind:value={editAppId}
            disabled={updatingConnector}
            maxlength={128}
          />
        </div>
        <div class="glass-form-row">
          <Input
            id="edit-connector-secret"
            label="New secret (optional)"
            type="password"
            tip="Leave blank to keep the existing secret. Microsoft 365: the Entra app client secret. cPanel: the API token. Shown once, never returned again."
            bind:value={editSecret}
            disabled={updatingConnector}
          />
        </div>
        <div class="glass-form-row">
          <label for="edit-connector-enabled-input">Enabled</label>
          <input
            id="edit-connector-enabled-input"
            type="checkbox"
            bind:checked={editEnabled}
            disabled={updatingConnector}
          />
          <InfoTip text="When enabled, Ruru reads the mail platform posture." />
        </div>
        {#if updateConnectorErr}
          <div class="glass-notice glass-notice--warning" role="alert">{updateConnectorErr}</div>
        {/if}
        <div class="glass-action-row">
          <Button variant="secondary" onclick={() => { showUpdateModal = false; updateConnectorErr = ''; }}>Cancel</Button>
          <Button type="submit" loading={updatingConnector}>{updatingConnector ? 'Saving...' : 'Save connector'}</Button>
        </div>
      </form>
    </Modal>
  {/if}

  {#if canManage && connectors.length > 0}
    <div class="glass-action-row" style="margin-top: var(--glass-space-4)">
      <Button variant="secondary" onclick={() => { showCreateModal = true; }}>
        Add another connector
      </Button>
    </div>
  {/if}

  <style>
    .card-desc {
      color: var(--glass-text-secondary);
      margin-bottom: var(--glass-space-4);
      font-size: var(--glass-type-sm);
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
    .glass-action-row {
      display: flex;
      gap: var(--glass-space-3);
      align-items: center;
      flex-wrap: wrap;
      margin-top: var(--glass-space-4);
    }
    .glass-notice {
      padding: var(--glass-space-3) var(--glass-space-4);
      border-radius: var(--glass-radius-sm);
      font-size: var(--glass-type-sm);
      line-height: 1.5;
    }
    .glass-notice--warning {
      background: var(--glass-status-warning-bg);
      border: 1px solid var(--glass-status-warning-border);
      color: var(--glass-status-warning);
      box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-warning-glow);
    }
    .glass-notice--protected {
      background: var(--glass-status-protected-bg);
      border: 1px solid var(--glass-status-protected-border);
      color: var(--glass-status-protected);
      box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-protected-glow);
    }
    .glass-notice--info {
      background: var(--glass-status-info-bg);
      border: 1px solid var(--glass-status-info-border);
      color: var(--glass-status-info);
      box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-info-glow);
    }
    .glass-table-wrap {
      overflow-x: auto;
      margin-top: var(--glass-space-4);
    }
    .glass-table {
      width: 100%;
      border-collapse: collapse;
      font-size: var(--glass-type-sm);
    }
    .glass-table th {
      text-align: left;
      padding: var(--glass-space-2) var(--glass-space-3);
      color: var(--glass-text-muted);
      font-size: var(--glass-type-xs);
      text-transform: uppercase;
      letter-spacing: 0.04em;
      border-bottom: 1px solid var(--glass-border);
    }
    .glass-table td {
      padding: var(--glass-space-2) var(--glass-space-3);
      border-bottom: 1px solid var(--glass-border);
      color: var(--glass-text-primary);
    }
    .glass-table tr:last-child td {
      border-bottom: none;
    }
    .owner-note {
      margin-top: var(--glass-space-1);
      font-size: var(--glass-type-xs);
      color: var(--glass-text-muted);
    }
    .glass-read-only-value {
      display: flex;
      align-items: center;
      gap: var(--glass-space-2);
      color: var(--glass-text-secondary);
      font-size: var(--glass-type-sm);
    }
  </style>
</Card>
