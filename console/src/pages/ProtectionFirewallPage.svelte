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
    Modal,
    Input,
    Select,
    Toggle,
    Table,
  } from '../lib/ui';
  import help from '../lib/help/protection-firewall';
  import {
    ruruApi,
    type ApiClient,
    type ApiPolicy,
    type ApiFirewallRule,
    type ApiFirewallProfile,
  } from '../lib/api';
  interface Props {
    client: ApiClient;
  }

  let { client }: Props = $props();

  let policy = $state<ApiPolicy | null>(null);
  let loading = $state(true);
  let error = $state('');
  let errorStatus = $state<number | null>(null);

  // Device-scoped data (selected device)
  let selectedDeviceId = $state<string>('');
  let devices = $state<Array<{ id: string; hostname: string; status: string }>>([]);
  let selectedDevice = $derived(devices.find(d => d.id === selectedDeviceId));
  let selectedDeviceIsIsolated = $derived(selectedDevice?.status === 'isolated');
  let firewallRules = $state<ApiFirewallRule[]>([]);
  let firewallProfiles = $state<ApiFirewallProfile[]>([]);
  let loadingDevice = $state(false);
  let deviceError = $state('');
  let deviceErrorStatus = $state<number | null>(null);

  // Modals
  let showAddRuleModal = $state(false);
  let showProfileModal = $state(false);
  let showDeleteRuleModal = $state(false);
  let confirmDeleteRuleId = $state<string>('');
  let editingProfile = $state<ApiFirewallProfile | null>(null);
  let saving = $state(false);
  let saveError = $state('');

  // Add rule form
  let newRule = $state({
    profile: 'domain' as 'domain' | 'private' | 'public',
    direction: 'inbound' as 'inbound' | 'outbound',
    action: 'allow' as 'allow' | 'block',
    name: '',
    description: '',
    protocol: 'tcp' as 'tcp' | 'udp' | 'any' | 'icmpv4' | 'icmpv6',
    local_address: '',
    remote_address: '',
    local_port: '',
    remote_port: '',
    interface_types: 'any',
    enabled: true,
  });

  // Edit profile form
  let profileForm = $state({
    profile: 'domain' as 'domain' | 'private' | 'public',
    enabled: true,
    default_inbound: 'block' as 'allow' | 'block',
    default_outbound: 'allow' as 'allow' | 'block',
    ruru_managed: true,
  });

  const profiles = [
    { key: 'domain' as const, label: 'Domain', help: 'Firewall state when connected to a domain network.' },
    { key: 'private' as const, label: 'Private', help: 'Firewall state when connected to a private (home/work) network.' },
    { key: 'public' as const, label: 'Public', help: 'Firewall state when connected to a public network (cafe, airport).' },
  ];

  onMount(() => {
    void load();
  });

  async function load(): Promise<void> {
    loading = true;
    error = '';
    try {
      policy = await ruruApi.getPolicy(client.id);
      await loadDevices();
    } catch (err) {
      const e = err as Error & { status?: number };
      error = e instanceof Error ? e.message : 'Could not load policy.';
      errorStatus = e.status ?? null;
    } finally {
      loading = false;
    }
  }

  async function loadDevices(): Promise<void> {
    try {
      const res = await ruruApi.listDevices(client.id);
      devices = res.devices.map(d => ({ id: d.id, hostname: d.hostname, status: d.status }));
      if (devices.length > 0 && !selectedDeviceId) {
        const firstDevice = devices[0];
        if (firstDevice) {
          selectedDeviceId = firstDevice.id;
          await loadDeviceFirewallData();
        }
      }
    } catch (err) {
      deviceError = err instanceof Error ? err.message : 'Could not load devices.';
    }
  }

  async function loadDeviceFirewallData(): Promise<void> {
    if (!selectedDeviceId) return;
    loadingDevice = true;
    deviceError = '';
    try {
      const [rulesRes, profilesRes] = await Promise.all([
        ruruApi.listDeviceFirewallRules(client.id, selectedDeviceId),
        ruruApi.listDeviceFirewallProfiles(client.id, selectedDeviceId),
      ]);
      firewallRules = rulesRes.rules;
      firewallProfiles = profilesRes.profiles;
    } catch (err) {
      const e = err as Error & { status?: number };
      deviceError = e instanceof Error ? e.message : 'Could not load firewall data.';
      deviceErrorStatus = e.status ?? null;
    } finally {
      loadingDevice = false;
    }
  }

  function getProfileStatus(profileKey: string): { enabled: boolean; defaultInbound: string; defaultOutbound: string } | null {
    const profile = firewallProfiles.find(p => p.profile === profileKey);
    if (!profile) return null;
    return {
      enabled: profile.enabled,
      defaultInbound: profile.default_inbound,
      defaultOutbound: profile.default_outbound,
    };
  }

  function getRulesForProfile(profileKey: string, direction: 'inbound' | 'outbound'): ApiFirewallRule[] {
    return firewallRules.filter(r => r.profile === profileKey && r.direction === direction);
  }

  function openAddRuleModal(): void {
    const availableProfiles = firewallProfiles.map(p => p.profile);
    const defaultProfile: 'domain' | 'private' | 'public' = availableProfiles.length > 0 ? availableProfiles[0] as 'domain' | 'private' | 'public' : 'domain';

    newRule = {
      profile: defaultProfile,
      direction: 'inbound',
      action: 'allow',
      name: '',
      description: '',
      protocol: 'tcp',
      local_address: '',
      remote_address: '',
      local_port: '',
      remote_port: '',
      interface_types: 'any',
      enabled: true,
    };
    saveError = '';
    showAddRuleModal = true;
  }

  async function createRule(): Promise<void> {
    if (!newRule.name.trim()) {
      saveError = 'Name is required.';
      return;
    }
    saving = true;
    saveError = '';
    try {
      const ruleData = { ...newRule, ruru_owned: true };
      await ruruApi.createDeviceFirewallRule(client.id, selectedDeviceId, ruleData);
      showAddRuleModal = false;
      await loadDeviceFirewallData();
    } catch (err) {
      saveError = err instanceof Error ? err.message : 'Failed to create rule.';
    } finally {
      saving = false;
    }
  }

  function handleAddRuleSubmit(e: Event): void {
    e.preventDefault();
    createRule();
  }

  async function deleteRule(ruleId: string): Promise<void> {
    confirmDeleteRuleId = ruleId;
    showDeleteRuleModal = true;
  }

  async function confirmDeleteRule(): Promise<void> {
    if (!confirmDeleteRuleId) return;
    try {
      await ruruApi.deleteDeviceFirewallRule(client.id, selectedDeviceId, confirmDeleteRuleId);
      await loadDeviceFirewallData();
    } catch (err) {
      alert(err instanceof Error ? err.message : 'Failed to delete rule.');
    } finally {
      confirmDeleteRuleId = '';
      showDeleteRuleModal = false;
    }
  }

  function openProfileModal(profile?: ApiFirewallProfile): void {
    if (profile) {
      profileForm = {
        profile: profile.profile,
        enabled: profile.enabled,
        default_inbound: profile.default_inbound,
        default_outbound: profile.default_outbound,
        ruru_managed: profile.ruru_managed,
      };
      editingProfile = profile;
    } else {
      profileForm = {
        profile: 'domain',
        enabled: true,
        default_inbound: 'block',
        default_outbound: 'allow',
        ruru_managed: true,
      };
      editingProfile = null;
    }
    saveError = '';
    showProfileModal = true;
  }

  async function saveProfile(): Promise<void> {
    saving = true;
    saveError = '';
    try {
      await ruruApi.upsertDeviceFirewallProfile(client.id, selectedDeviceId, profileForm);
      showProfileModal = false;
      editingProfile = null;
      await loadDeviceFirewallData();
    } catch (err) {
      saveError = err instanceof Error ? err.message : 'Failed to save profile.';
    } finally {
      saving = false;
    }
  }

  function handleSaveProfileSubmit(e: Event): void {
    e.preventDefault();
    saveProfile();
  }

  function defaultInboundTone(val: 'allow' | 'block'): 'good' | 'warning' {
    return val === 'block' ? 'warning' : 'good';
  }

  function defaultOutboundTone(val: 'allow' | 'block'): 'good' | 'warning' {
    return val === 'allow' ? 'good' : 'warning';
  }
</script>

{#if loading}
  <PageHeader title="Firewall" detail="Windows Firewall profiles and rules per device." {help} />
  <div class="glass-settings-skeleton">
    {#each profiles as p (p.key)}
      <Card><Skeleton lines={2} label={`Loading ${p.label}`} /></Card>
    {/each}
  </div>
{:else if error}
  <PageHeader title="Firewall" detail="Windows Firewall profiles and rules per device." {help} />
  <Card><LoadError status={errorStatus} message={error} onRetry={load} /></Card>
{:else}
  <PageHeader title="Firewall" detail="Windows Firewall profiles and rules per device. Manage profile states, default actions, and Ruru-owned allow/block rules." {help} />

  <Card heading="Active template" subheading={policy?.template ?? 'recommended'}>
    <div class="glass-policy-meta">
      {policy ? `Policy: ${policy.name}` : 'No policy assigned'}
    </div>
  </Card>

  <Card>
    <div class="glass-device-selector">
      <Select
        id="firewall-device-select"
        label="Device"
        bind:value={selectedDeviceId}
        options={devices.map(d => ({ value: d.id, label: d.hostname ?? d.id }))}
        onchange={loadDeviceFirewallData}
        disabled={loadingDevice}
      />
      {#if loadingDevice}
        <span class="glass-muted">Loading firewall data...</span>
      {:else if deviceError}
        <span class="glass-text-danger">{deviceError} <Button variant="secondary" onclick={loadDeviceFirewallData}>Try again</Button></span>
      {:else if devices.length === 0}
        <span class="glass-muted">No devices enrolled. Add a device to manage its firewall.</span>
      {/if}
    </div>
  </Card>

  {#if selectedDeviceId}
    {#if selectedDeviceIsIsolated}
      <div class="glass-notice glass-notice--info" role="status">
        <p>This device is in isolation mode. It keeps its isolation when a firewall policy is applied. Release isolation from the device details page to restore normal network access.</p>
      </div>
    {/if}
    <div class="glass-firewall-profiles">
      {#if deviceError}
        <Card><LoadError status={deviceErrorStatus} message={deviceError} onRetry={loadDeviceFirewallData} /></Card>
      {:else}
        {#each profiles as p (p.key)}
          <Card heading="{p.label} Profile">
            <InfoTip text={p.help} />
            <div class="glass-profile-actions">
              <Button variant="secondary" onclick={() => openProfileModal(firewallProfiles.find(f => f.profile === p.key) ?? undefined)}>
                Edit Profile
              </Button>
            </div>

            <div class="glass-profile-status">
            {#if getProfileStatus(p.key)}
              <div class="glass-status-item">
                <span class="glass-status-label">Profile State</span>
                <StatusPill tone={getProfileStatus(p.key)!.enabled ? 'good' : 'warning'}>
                  {getProfileStatus(p.key)!.enabled ? 'Enabled' : 'Disabled'}
                </StatusPill>
              </div>
              <div class="glass-status-item">
                <span class="glass-status-label">Default Inbound</span>
                <StatusPill tone={defaultInboundTone(getProfileStatus(p.key)!.defaultInbound as 'allow' | 'block')}>
                  {getProfileStatus(p.key)!.defaultInbound === 'block' ? 'Block' : 'Allow'}
                </StatusPill>
              </div>
              <div class="glass-status-item">
                <span class="glass-status-label">Default Outbound</span>
                <StatusPill tone={defaultOutboundTone(getProfileStatus(p.key)!.defaultOutbound as 'allow' | 'block')}>
                  {getProfileStatus(p.key)!.defaultOutbound === 'allow' ? 'Allow' : 'Block'}
                </StatusPill>
              </div>
            {:else}
              <div class="glass-status-item">
                <span class="glass-muted">Profile not configured. Click Edit Profile to set defaults.</span>
              </div>
            {/if}
            </div>

            <div class="glass-rules-section">
              <div class="glass-rules-header">
                <h4>Inbound Rules</h4>
                {#if getProfileStatus(p.key)}
                  <Button variant="secondary" onclick={() => { newRule.profile = p.key; newRule.direction = 'inbound'; openAddRuleModal(); }}>
                    Add Rule
                  </Button>
                {:else}
                  <span class="glass-muted">Configure profile first to add rules.</span>
                {/if}
              </div>
              {#if getRulesForProfile(p.key, 'inbound').length === 0}
                <p class="glass-muted">No inbound rules. Ruru-owned rules only.</p>
              {:else}
                <Table
                  columns={[
                    { key: 'name', label: 'Name', sortable: false },
                    { key: 'action', label: 'Action', sortable: false },
                    { key: 'protocol', label: 'Protocol', sortable: false },
                    { key: 'local_port', label: 'Local Port', sortable: false },
                    { key: 'remote_port', label: 'Remote Port', sortable: false },
                    { key: 'enabled', label: 'Enabled', sortable: false },
                    { key: 'actions', label: '', sortable: false },
                  ]}
                rows={getRulesForProfile(p.key, 'inbound').map((rule) => ({
                  id: rule.id,
                  name: rule.name,
                  action: rule.action,
                  protocol: rule.protocol,
                  local_port: rule.local_port || 'Any',
                  remote_port: rule.remote_port || 'Any',
                  enabled: rule.enabled ? 'Yes' : 'No',
                }))}
                  caption={`Inbound firewall rules for ${p.label} profile`}
                >
                  {#snippet cell(row, col)}
                    {#if col === 'action'}
                      <StatusPill tone={row.action === 'block' ? 'warning' : 'good'}>{row.action}</StatusPill>
                    {:else if col === 'enabled'}
                      <StatusPill tone={row.enabled === 'Yes' ? 'good' : 'info'}>{row.enabled}</StatusPill>
                    {:else if col === 'actions'}
                      <Button variant="secondary" size="sm" onclick={() => deleteRule(String(row.id))}>Delete</Button>
                    {:else}
                      {row[col] ?? ''}
                    {/if}
                  {/snippet}
                </Table>
              {/if}

              <div class="glass-rules-header">
                <h4>Outbound Rules</h4>
                {#if getProfileStatus(p.key)}
                  <Button variant="secondary" onclick={() => { newRule.profile = p.key; newRule.direction = 'outbound'; openAddRuleModal(); }}>
                    Add Rule
                  </Button>
                {:else}
                  <span class="glass-muted">Configure profile first to add rules.</span>
                {/if}
              </div>
              {#if getRulesForProfile(p.key, 'outbound').length === 0}
                <p class="glass-muted">No outbound rules. Ruru-owned rules only.</p>
              {:else}
                <Table
                  columns={[
                    { key: 'name', label: 'Name', sortable: false },
                    { key: 'action', label: 'Action', sortable: false },
                    { key: 'protocol', label: 'Protocol', sortable: false },
                    { key: 'local_port', label: 'Local Port', sortable: false },
                    { key: 'remote_port', label: 'Remote Port', sortable: false },
                    { key: 'enabled', label: 'Enabled', sortable: false },
                    { key: 'actions', label: '', sortable: false },
                  ]}
                rows={getRulesForProfile(p.key, 'outbound').map((rule) => ({
                  id: rule.id,
                  name: rule.name,
                  action: rule.action,
                  protocol: rule.protocol,
                  local_port: rule.local_port || 'Any',
                  remote_port: rule.remote_port || 'Any',
                  enabled: rule.enabled ? 'Yes' : 'No',
                }))}
                  caption={`Outbound firewall rules for ${p.label} profile`}
                >
                  {#snippet cell(row, col)}
                    {#if col === 'action'}
                      <StatusPill tone={row.action === 'block' ? 'warning' : 'good'}>{row.action}</StatusPill>
                    {:else if col === 'enabled'}
                      <StatusPill tone={row.enabled === 'Yes' ? 'good' : 'info'}>{row.enabled}</StatusPill>
                    {:else if col === 'actions'}
                      <Button variant="secondary" size="sm" onclick={() => deleteRule(String(row.id))}>Delete</Button>
                    {:else}
                      {row[col] ?? ''}
                    {/if}
                  {/snippet}
                </Table>
              {/if}
            </div>
          </Card>
        {/each}
      {/if}
    </div>
  {/if}
{/if}

<!-- Add Rule Modal -->
{#if showAddRuleModal}
  <Modal title="Add Firewall Rule" open={showAddRuleModal} onclose={() => showAddRuleModal = false}>
    <form onsubmit={handleAddRuleSubmit}>
      <div class="glass-form">
        <div class="glass-form-row">
          <Select
            id="add-rule-profile"
            label="Profile"
            bind:value={newRule.profile}
            options={firewallProfiles.map(p => ({ value: p.profile, label: p.profile.charAt(0).toUpperCase() + p.profile.slice(1) }))}
          />
        </div>
        <div class="glass-form-row">
          <Select
            id="add-rule-direction"
            label="Direction"
            bind:value={newRule.direction}
            options={[
              { value: 'inbound', label: 'Inbound' },
              { value: 'outbound', label: 'Outbound' },
            ]}
          />
        </div>
        <div class="glass-form-row">
          <Select
            id="add-rule-action"
            label="Action"
            bind:value={newRule.action}
            options={[
              { value: 'allow', label: 'Allow' },
              { value: 'block', label: 'Block' },
            ]}
          />
        </div>
        <div class="glass-form-row">
          <Input
            id="add-rule-name"
            label="Name"
            bind:value={newRule.name}
            placeholder="e.g., Allow RDP from management subnet"
            required
          />
        </div>
        <div class="glass-form-row">
          <Input
            id="add-rule-description"
            label="Description"
            bind:value={newRule.description}
            placeholder="Optional description"
          />
        </div>
        <div class="glass-form-row">
          <Select
            id="add-rule-protocol"
            label="Protocol"
            bind:value={newRule.protocol}
            options={[
              { value: 'tcp', label: 'TCP' },
              { value: 'udp', label: 'UDP' },
              { value: 'any', label: 'Any' },
              { value: 'icmpv4', label: 'ICMPv4' },
              { value: 'icmpv6', label: 'ICMPv6' },
            ]}
          />
        </div>
        <div class="glass-form-row">
          <Input
            id="add-rule-local-port"
            label="Local Port"
            bind:value={newRule.local_port}
            placeholder="e.g., 3389 or 80,443"
          />
        </div>
        <div class="glass-form-row">
          <Input
            id="add-rule-remote-port"
            label="Remote Port"
            bind:value={newRule.remote_port}
            placeholder="Any"
          />
        </div>
        <div class="glass-form-row">
          <Input
            id="add-rule-local-address"
            label="Local Address"
            bind:value={newRule.local_address}
            placeholder="Any"
          />
        </div>
        <div class="glass-form-row">
          <Input
            id="add-rule-remote-address"
            label="Remote Address"
            bind:value={newRule.remote_address}
            placeholder="Any"
          />
        </div>
        <div class="glass-form-row">
          <Select
            id="add-rule-interface-types"
            label="Interface Types"
            bind:value={newRule.interface_types}
            options={[
              { value: 'any', label: 'Any' },
              { value: 'lan', label: 'LAN' },
              { value: 'wireless', label: 'Wireless' },
              { value: 'ras', label: 'RAS' },
            ]}
          />
        </div>
        <div class="glass-form-row">
          <Toggle id="add-rule-enabled" label="Enabled" bind:checked={newRule.enabled} />
        </div>
      </div>
      {#if saveError}
        <div class="glass-error-banner">{saveError}</div>
      {/if}
      <div class="glass-modal-actions">
        <Button variant="secondary" type="button" onclick={() => showAddRuleModal = false}>Cancel</Button>
        <Button type="submit" disabled={saving}>{saving ? 'Saving...' : 'Create Rule'}</Button>
      </div>
    </form>
  </Modal>
{/if}

<!-- Edit Profile Modal -->
{#if showProfileModal}
  <Modal title={editingProfile ? 'Edit Firewall Profile' : 'Set Firewall Profile Defaults'} open={showProfileModal} onclose={() => { showProfileModal = false; editingProfile = null; }}>
    <form onsubmit={handleSaveProfileSubmit}>
      <div class="glass-form">
        <div class="glass-form-row">
          <Select
            id="edit-profile-profile"
            label="Profile"
            bind:value={profileForm.profile}
            options={[
              { value: 'domain', label: 'Domain' },
              { value: 'private', label: 'Private' },
              { value: 'public', label: 'Public' },
            ]}
            disabled={!!editingProfile}
          />
        </div>
        <div class="glass-form-row">
          <Toggle id="edit-profile-enabled" label="Enabled" bind:checked={profileForm.enabled} />
        </div>
        <div class="glass-form-row">
          <Select
            id="edit-profile-default-inbound"
            label="Default Inbound"
            bind:value={profileForm.default_inbound}
            options={[
              { value: 'block', label: 'Block' },
              { value: 'allow', label: 'Allow' },
            ]}
          />
        </div>
        <div class="glass-form-row">
          <Select
            id="edit-profile-default-outbound"
            label="Default Outbound"
            bind:value={profileForm.default_outbound}
            options={[
              { value: 'allow', label: 'Allow' },
              { value: 'block', label: 'Block' },
            ]}
          />
        </div>
        <div class="glass-form-row">
          <Toggle id="edit-profile-ruru-managed" label="Ruru Managed" bind:checked={profileForm.ruru_managed} />
        </div>
      </div>
      {#if saveError}
        <div class="glass-error-banner">{saveError}</div>
      {/if}
      <div class="glass-modal-actions">
        <Button variant="secondary" type="button" onclick={() => { showProfileModal = false; editingProfile = null; }}>Cancel</Button>
        <Button type="submit" disabled={saving}>{saving ? 'Saving...' : 'Save Profile'}</Button>
      </div>
    </form>
  </Modal>
{/if}

<!-- Delete Rule Confirmation Modal -->
{#if showDeleteRuleModal}
  <Modal title="Delete Firewall Rule" open={showDeleteRuleModal} onclose={() => { showDeleteRuleModal = false; confirmDeleteRuleId = ''; }}>
    <p>Delete this firewall rule? This action cannot be undone.</p>
    <div class="glass-modal-actions">
      <Button variant="secondary" onclick={() => { showDeleteRuleModal = false; confirmDeleteRuleId = ''; }}>Cancel</Button>
      <Button variant="danger" onclick={confirmDeleteRule}>Delete</Button>
    </div>
  </Modal>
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
  .glass-text-danger {
    color: var(--glass-status-danger);
  }
  .glass-device-selector {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-2);
  }
  .glass-firewall-profiles {
    display: grid;
    gap: var(--glass-space-4);
    margin-top: var(--glass-space-4);
  }
  .glass-profile-actions {
    display: flex;
    justify-content: flex-end;
    gap: var(--glass-space-2);
    margin-bottom: var(--glass-space-4);
  }
  .glass-profile-status {
    display: flex;
    gap: var(--glass-space-4);
    flex-wrap: wrap;
    margin-bottom: var(--glass-space-4);
    padding: var(--glass-space-3);
    border-radius: var(--glass-radius-sm);
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    background: var(--glass-surface-fill);
    backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    -webkit-backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
  }
  .glass-status-item {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-1);
  }
  .glass-status-label {
    font-size: var(--glass-type-xs);
    color: var(--glass-text-secondary);
  }
  .glass-rules-section {
    margin-top: var(--glass-space-4);
  }
  .glass-rules-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: var(--glass-space-2);
  }
  .glass-rules-header h4 {
    margin: 0;
    font-size: var(--glass-type-xs);
    font-weight: var(--glass-weight-semibold);
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--glass-text-secondary);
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
  .glass-error-banner {
    padding: var(--glass-space-3) var(--glass-space-4);
    border-radius: var(--glass-radius-sm);
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    background: var(--glass-status-danger-bg);
    color: var(--glass-status-danger);
    font-size: var(--glass-type-xs);
    margin-bottom: var(--glass-space-3);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-danger-glow);
  }
  .glass-modal-actions {
    display: flex;
    justify-content: flex-end;
    gap: var(--glass-space-2);
    padding-top: var(--glass-space-3);
    border-top: 1px solid rgba(255, 255, 255, 0.08);
    margin-top: var(--glass-space-2);
  }
  .glass-notice {
    padding: var(--glass-space-3) var(--glass-space-4);
    border-radius: var(--glass-radius-sm);
    font-size: var(--glass-type-sm);
    line-height: 1.5;
    margin-bottom: var(--glass-space-4);
  }
  .glass-notice--info {
    border: 1px solid var(--glass-status-info-border);
    color: var(--glass-status-info);
    background: var(--glass-status-info-bg);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-info-glow);
  }
</style>
