<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { ruruApi, type ApiClient, type AuthMeResponse } from '../lib/api';
  import DataState from '../lib/DataState.svelte';
  import ClientSitesSettings from '../components/client/ClientSitesSettings.svelte';
  import { Badge, Button, Card, EmptyState, InfoTip, Input, Modal, PageHeader, Table, InstallerGenerateModal } from '../lib/ui';
  import help from '../lib/help/clients';

  interface Props {
    clients: ApiClient[];
    loading?: boolean;
    error?: string;
    installMode?: 'single_company' | 'provider';
    currentAdmin?: AuthMeResponse['admin'] | null;
    onOpenClient: (clientId: string) => void;
    onAddDevices: (clientId: string) => void;
    onClientCreated: () => Promise<void>;
  }

  let { clients, loading = false, error = '', installMode = 'single_company', currentAdmin = null, onOpenClient, onAddDevices, onClientCreated }: Props = $props();
  const isSingleCompany = $derived(installMode === 'single_company');
  const primaryCompany = $derived(clients[0] ?? null);

  let query = $state('');
  let installerModalOpen = $state(false);
  let installerClientId = $state('');
  let installerClientName = $state('');

  function openInstaller(clientId: string, clientName: string): void {
    installerClientId = clientId;
    installerClientName = clientName;
    installerModalOpen = true;
  }

  let newName = $state('');
  let newContactPerson = $state('');
  let newContactEmail = $state('');
  let creating = $state(false);
  let errMsg = $state('');

  // Advanced fields
  let showAdvanced = $state(false);
  let newCountry = $state('New Zealand');
  let newSupportEmail = $state('');
  let newAlertEmail = $state('');
  let newIsSelf = $state(false);

  let addClientDialogOpen = $state(false);

  function openAddClientDialog(): void {
    addClientDialogOpen = true;
  }

  function closeAddClientDialog(): void {
    addClientDialogOpen = false;
    newName = '';
    newContactPerson = '';
    newContactEmail = '';
    newSupportEmail = '';
    newAlertEmail = '';
    newCountry = 'New Zealand';
    newIsSelf = false;
    showAdvanced = false;
    errMsg = '';
    creating = false;
  }

  async function handleCreate(e: Event): Promise<void> {
    e.preventDefault();
    errMsg = '';
    creating = true;
    try {
      await ruruApi.createClient({
        name: newName.trim(),
        country: newCountry.trim(),
        contact_person: newContactPerson.trim(),
        contact_email: newContactEmail.trim(),
        support_email: newSupportEmail.trim() || undefined,
        alert_email: newAlertEmail.trim() || undefined,
        is_self: newIsSelf,
      });
      closeAddClientDialog();
      await onClientCreated();
    } catch (err) {
      errMsg = err instanceof Error ? err.message : 'Failed to create Client.';
    } finally {
      creating = false;
    }
  }

  const clientColumns = [
    { key: 'client', label: 'Client' },
    { key: 'devices', label: 'Devices' },
    { key: 'score', label: 'Score' },
    { key: 'contact', label: 'Contact' },
    { key: 'actions', label: 'Actions' },
  ];

  const filteredClients = $derived.by(() => {
    const q = query.trim().toLowerCase();
    if (!q) return clients;
    return clients.filter((client) => client.name.toLowerCase().includes(q));
  });

  const clientRows = $derived(
    filteredClients.map((client) => ({
      id: client.id,
      name: client.name,
      is_self: client.is_self,
      country: client.country,
      plan: client.plan,
      online_count: client.online_count,
      device_count: client.device_count,
      measured_device_count: client.measured_device_count,
      posture_score: client.posture_score,
      contact_person: client.contact_person,
      contact_email: client.contact_email,
    }))
  );
</script>

{#if isSingleCompany}
  <PageHeader title="Sites" detail="Manage sites for your company and organise computers by location.">
    {#snippet actions()}
      {#if primaryCompany}
        <div class="glass-action-row">
          <Button onclick={() => onAddDevices(primaryCompany.id)}>Add devices</Button>
          <Button variant="secondary" onclick={() => onOpenClient(primaryCompany.id)}>Site settings</Button>
        </div>
      {/if}
    {/snippet}
  </PageHeader>

  {#if primaryCompany}
    <ClientSitesSettings
      clientId={primaryCompany.id}
      currentAdmin={currentAdmin}
      onSaved={onClientCreated}
    />
  {:else if error}
    <DataState state="error" title="Could not load company" detail={error} />
  {:else}
    <EmptyState title="No company found" detail="Complete setup to create your company and Default Site." />
  {/if}
{:else}
<PageHeader title="Managed clients" detail="Manage organisations and add their computers." {help}>
  {#snippet actions()}
    <div class="glass-action-row">
      <Button onclick={openAddClientDialog}>Add client</Button>
    </div>
  {/snippet}
</PageHeader>

<Modal open={addClientDialogOpen} title="Add a Client" onclose={closeAddClientDialog}>
  <form onsubmit={handleCreate} class="glass-form">
    <p class="glass-card__subheading">Every new device joining a Client starts with all Recommended security modules turned on (you can opt out per Client or per device).</p>
    {#if errMsg}
      <DataState state="error" title="Could not create a Client" detail={errMsg} />
    {/if}
    <div class="glass-form-grid">
      <Input
        id="cli-name"
        label="Company name"
        tip="Registered or trading name of your Company organisation."
        required
        bind:value={newName}
      />
      <Input
        id="cli-contact-person"
        label="Contact person"
        tip="Primary person at your Company organisation for reports, approvals, and general security updates."
        required
        bind:value={newContactPerson}
      />
      <Input
        id="cli-contact-email"
        label="Contact email"
        type="email"
        tip="Primary email address for your Company contact person and regular health reports."
        required
        bind:value={newContactEmail}
      />
    </div>

    <Button type="button" variant="ghost" size="sm" onclick={() => showAdvanced = !showAdvanced}>
      {showAdvanced ? 'Hide advanced options' : 'Show advanced options'}
    </Button>

    {#if showAdvanced}
      <div class="glass-advanced-section">
        <div class="glass-form-grid">
          <Input
            id="cli-country"
            label="Country"
            tip="Country or 2 letter country code where your Company operates, such as New Zealand or NZ."
            bind:value={newCountry}
          />
          <Input
            id="cli-support-email"
            label="Support email"
            type="email"
            tip="IT helpdesk or support email address that staff at your Company contact when they need help."
            bind:value={newSupportEmail}
          />
          <Input
            id="cli-alert-email"
            label="Alert email"
            type="email"
            tip="Email address where urgent security alerts for your Company should be routed. Leave blank to use the contact email."
            bind:value={newAlertEmail}
          />
        </div>
        <div class="glass-form-field">
          <label class="glass-checkbox-label">
            <input type="checkbox" bind:checked={newIsSelf} />
            <span>My own organisation (Self Client)</span>
            <InfoTip text="Mark your Company as your own company or internal MSP computers." />
          </label>
        </div>
      </div>
    {/if}

    <div class="glass-action-row">
      <Button type="button" variant="secondary" onclick={closeAddClientDialog}>Cancel</Button>
      <Button type="submit" loading={creating}>{creating ? 'Creating...' : 'Create Client'}</Button>
    </div>
  </form>
</Modal>

<Card heading={`Your Clients (${clients.length})`}>
  {#if loading && clients.length === 0}
    <DataState state="loading" title="Loading Clients" detail="Client records are being refreshed." />
  {:else if error && clients.length === 0}
    <DataState state="error" title="Could not load Clients" detail={error} />
  {:else}
    {#if error}
      <div class="glass-notice glass-notice--warning" role="status">
        <span>{error}</span>
        <Button variant="secondary" onclick={() => void onClientCreated()}>Try again</Button>
      </div>
    {/if}
    <div class="client-toolbar">
      <Input
        id="cli-filter"
        label="Search clients"
        type="search"
        tip="Type part of a company name to show only matching clients."
        bind:value={query}
      />
      <span class="result-count">{filteredClients.length} {filteredClients.length === 1 ? 'client' : 'clients'}</span>
    </div>
    {#if filteredClients.length === 0}
      {#if clients.length === 0}
        <EmptyState title="Add your first Client" detail="Add a client to start managing computers.">{#snippet action()}<Button onclick={openAddClientDialog}>Add client</Button>{/snippet}</EmptyState>
      {:else}
        <DataState state="empty" title="No matching clients" detail="Try a different search term." />
      {/if}
    {:else}
      <Table
        columns={clientColumns}
        rows={clientRows}
        caption="Clients, device counts, posture scores, contacts, and actions"
      >
        {#snippet cell(row, key)}
          {#if key === 'client'}
            <Button variant="ghost" size="sm" onclick={() => onOpenClient(String(row.id))}>
              {String(row.name)}
            </Button>
            {#if row.is_self}
              <Badge tone="protected">Your organisation</Badge>
            {/if}
            <div class="glass-meta-line">{String(row.country)} · {String(row.plan)}</div>
          {:else if key === 'devices'}
            {String(row.online_count)} / {String(row.device_count)} online
          {:else if key === 'score'}
            {Number(row.measured_device_count ?? 0) > 0 ? `${String(row.posture_score)}/100` : 'Not measured yet (Linux checks coming soon)'}
          {:else if key === 'contact'}
            {#if row.contact_person}
              <div><strong>{String(row.contact_person)}</strong></div>
            {/if}
            <div>{String(row.contact_email)}</div>
          {:else if key === 'actions'}
            <div class="glass-action-row">
              <Button variant="secondary" size="sm" onclick={() => onAddDevices(String(row.id))}>Add devices</Button>
              <Button variant="secondary" size="sm" onclick={() => openInstaller(String(row.id), String(row.name))}>Generate installer</Button>
            </div>
          {/if}
        {/snippet}
      </Table>
    {/if}
  {/if}
</Card>

{#if installerModalOpen}
  <InstallerGenerateModal
    open={installerModalOpen}
    clientId={installerClientId}
    clientName={installerClientName}
    onclose={() => { installerModalOpen = false; }}
  />
{/if}
{/if}

<style>
  .glass-action-row {
    display: flex;
    gap: var(--glass-space-3);
    align-items: center;
    flex-wrap: wrap;
  }
  .glass-advanced-section {
    margin-top: var(--glass-space-4);
    padding-top: var(--glass-space-4);
    border-top: 1px solid rgba(255, 255, 255, 0.1);
  }
  .glass-form-field {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-1);
  }
  .glass-checkbox-label {
    display: flex;
    align-items: center;
    gap: var(--glass-space-2);
    cursor: pointer;
    font-size: var(--glass-type-base);
  }
  .glass-checkbox-label input {
    width: 0;
    height: 0;
    opacity: 0;
  }
  .glass-meta-line {
    font-size: var(--glass-type-sm);
    color: var(--glass-text-muted);
    margin-top: var(--glass-space-1);
  }
  .glass-notice {
    padding: var(--glass-space-3) var(--glass-space-4);
    border-radius: var(--glass-radius-sm);
    font-size: var(--glass-type-sm);
    line-height: 1.5;
    display: flex;
    align-items: center;
    gap: var(--glass-space-3);
    flex-wrap: wrap;
  }
  .glass-notice--warning {
    background: var(--glass-status-warning-bg);
    border: 1px solid var(--glass-status-warning-border);
    color: var(--glass-status-warning);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-warning-glow);
  }
  .client-toolbar {
    display: flex;
    align-items: end;
    gap: var(--glass-space-4);
    margin-bottom: var(--glass-space-4);
    flex-wrap: wrap;
  }
  .client-toolbar > :first-child {
    width: min(420px, 100%);
  }
  .result-count {
    color: var(--glass-text-muted);
    font-size: var(--glass-type-sm);
    white-space: nowrap;
  }
</style>
