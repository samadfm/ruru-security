<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { ruruApi, type ApiHomeCustomer } from '../lib/api';
  import DataState from '../lib/DataState.svelte';
  import { Badge, Button, Card, InfoTip, Input, Modal, PageHeader } from '../lib/ui';
  import help from '../lib/help/home';

  interface Props {
    onOpenCustomer: (customer: ApiHomeCustomer) => void;
  }

  let { onOpenCustomer }: Props = $props();

  let addCustomerDialogOpen = $state(false);
  let newName = $state('');
  let newEmail = $state('');

  let creating = $state(false);
  let errMsg = $state('');



  function openAddCustomerDialog(): void {
    addCustomerDialogOpen = true;
    errMsg = '';
  }

  function closeAddCustomerDialog(): void {
    addCustomerDialogOpen = false;
    newName = '';
    newEmail = '';
    errMsg = '';
    creating = false;
  }

  async function handleCreate(e: Event): Promise<void> {
    e.preventDefault();
    errMsg = '';
    const name = newName.trim();
    const email = newEmail.trim();
    if (name.length === 0) {
      errMsg = 'Enter a family name.';
      return;
    }
    if (name.length > 128) {
      errMsg = 'Family name must be 128 characters or fewer.';
      return;
    }
    if (email.length === 0) {
      errMsg = 'Enter a contact email.';
      return;
    }
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
      errMsg = 'Enter a valid email address.';
      return;
    }
    creating = true;
    try {
      await ruruApi.createHomeCustomer({ name, contact_email: email });
      closeAddCustomerDialog();
      await loadHomeCustomers();
    } catch (err) {
      errMsg = err instanceof Error ? err.message : 'Failed to add Home customer.';
    } finally {
      creating = false;
    }
  }

  let homeCustomers = $state<ApiHomeCustomer[]>([]);
  let loading = $state(true);
  let error = $state('');

  async function loadHomeCustomers(): Promise<void> {
    loading = true;
    error = '';
    try {
      const res = await ruruApi.listHomeCustomers();
      homeCustomers = res.customers ?? [];
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to load Home customers.';
    } finally {
      loading = false;
    }
  }

  function formatRelativeTime(iso: string): string {
    const date = new Date(iso);
    const now = new Date();
    const diffMs = now.getTime() - date.getTime();
    const diffMins = Math.floor(diffMs / 60000);
    const diffHours = Math.floor(diffMs / 3600000);
    const diffDays = Math.floor(diffMs / 86400000);
    if (diffMins < 1) return 'Just now';
    if (diffMins < 60) return `${diffMins}m ago`;
    if (diffHours < 24) return `${diffHours}h ago`;
    return `${diffDays}d ago`;
  }

  function licenceTone(status: string): 'protected' | 'warning' | 'danger' | 'info' {
    switch (status) {
      case 'active':
        return 'protected';
      case 'trial':
        return 'warning';
      case 'expired':
        return 'danger';
      default:
        return 'info';
    }
  }

  // Initial load
  $effect(() => {
    loadHomeCustomers();
  });
</script>

<PageHeader title="Home" detail="Home edition customers who signed up from the website." {help}>
  {#snippet actions()}
    <div class="home-add-customer">
      <Button onclick={openAddCustomerDialog}>Add Home customer</Button>
      <p class="home-signup-hint">Home customers can also sign up from the website.</p>
    </div>
  {/snippet}
</PageHeader>

<Card heading={`Home Customers (${homeCustomers.length})`}>
  {#if loading && homeCustomers.length === 0}
    <DataState state="loading" title="Loading Home customers" detail="Customer records are being refreshed." />
  {:else if error && homeCustomers.length === 0}
    <DataState state="error" title="Could not load Home customers" detail={error} />
  {:else}
    {#if error}
      <div class="glass-notice glass-notice--warning" role="status">
        <span>{error}</span>
        <Button variant="secondary" onclick={loadHomeCustomers}>Try again</Button>
      </div>
    {/if}
    {#if homeCustomers.length === 0}
      <DataState state="empty" title="No Home customers yet" detail="Home customers appear here when families sign up from the website." />
    {:else}
      <div class="glass-table-wrap">
        <table class="glass-table">
          <caption class="glass-visually-hidden">Home customers, device counts, licence status, last seen, and alerts</caption>
          <thead>
            <tr>
              <th>Family</th>
              <th>Devices<InfoTip text="Shows online devices compared with all enrolled devices in this family." /></th>
              <th>Licence<InfoTip text="Current licence status and expiry." /></th>
              <th>Last seen<InfoTip text="Most recent check-in from any device in this family." /></th>
              <th>Alerts<InfoTip text="Open security alerts for devices in this family." /></th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {#each homeCustomers as customer (customer.id)}
              <tr>
                <td>
                  <Button variant="ghost" size="sm" onclick={() => onOpenCustomer(customer)}>
                    {customer.name}
                  </Button>
                  <div class="home-meta">{customer.country} · {customer.contact_email}</div>
                </td>
                <td>{customer.online_count} / {customer.device_count} online</td>
                <td>
                  <Badge tone={licenceTone(customer.licence_status)}>
                    {customer.licence_status}
                  </Badge>
                  {#if customer.licence_expires_at}
                    <span class="home-licence-expiry">Expires {new Date(customer.licence_expires_at).toLocaleDateString()}</span>
                  {/if}
                </td>
                <td>
                  {#if customer.last_seen && customer.last_seen !== ''}
                    {formatRelativeTime(customer.last_seen)}
                  {:else}
                    <span class="home-muted">Never</span>
                  {/if}
                </td>
                <td>
                  {#if customer.alerts && customer.alerts.length > 0}
                    <Badge tone="warning">{customer.alerts.length} open</Badge>
                  {:else}
                    <Badge tone="protected">None</Badge>
                  {/if}
                </td>
                <td>
                  <Button variant="secondary" size="sm" onclick={() => onOpenCustomer(customer)}>View</Button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  {/if}
</Card>

{#if addCustomerDialogOpen}
  <Modal open={addCustomerDialogOpen} title="Add a Home customer" onclose={closeAddCustomerDialog}>
    <form onsubmit={handleCreate} class="glass-form">
      {#if errMsg}
        <DataState state="error" title="Could not add Home customer" detail={errMsg} />
      {/if}
      <div class="glass-form-grid">
        <Input
          id="hc-name"
          label="Family name"
          tip="The family name shown in the Home customers list."
          required
          maxlength={128}
          bind:value={newName}
        />
        <Input
          id="hc-email"
          label="Contact email"
          type="email"
          tip="Primary email address for this family."
          required
          bind:value={newEmail}
        />

      </div>
      <div class="glass-action-row">
        <Button type="button" variant="secondary" onclick={closeAddCustomerDialog}>Cancel</Button>
        <Button type="submit" loading={creating}>
          {creating ? 'Adding...' : 'Add customer'}
        </Button>
      </div>
    </form>
  </Modal>
{/if}

<style>
  .glass-action-row {
    display: flex;
    gap: var(--glass-space-3);
    align-items: center;
    margin-top: var(--glass-space-4);
  }
  .home-meta {
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
    margin-top: var(--glass-space-1);
  }
  .home-muted {
    color: var(--glass-text-muted);
    font-size: var(--glass-type-xs);
  }
  .home-licence-expiry {
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
    display: block;
    margin-top: var(--glass-space-1);
  }
  .home-add-customer {
    display: flex;
    flex-direction: column;
    align-items: start;
    gap: var(--glass-space-1);
  }
  .home-signup-hint {
    margin: 0;
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
  }
</style>
