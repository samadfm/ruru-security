<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import {
    Button,
    Card,
    PageHeader,
    EmptyState,
    LoadError,
    Skeleton,
    InfoTip,
    StatusPill,
    Modal,
    Select,
    Textarea,
    Table,
    Tabs,
  } from '../lib/ui';
  import help from '../lib/help/protection-web-filtering';
  import {
    ruruApi,
    type ApiClient,
    type ApiDevice,
    type ApiWebPolicy,
    type ApiWebAccessRequest,
  } from '../lib/api';

  interface Props {
    client: ApiClient;
  }

  let { client }: Props = $props();

  // Client policy state
  let clientPolicy = $state<ApiWebPolicy | null>(null);
  let clientPolicyLoading = $state(true);
  let clientPolicyError = $state('');
  let clientPolicyErrorStatus = $state<number | null>(null);

  // Device policies state
  let devicePolicies = $state<ApiWebPolicy[]>([]);
  let devicePoliciesLoading = $state(false);
  let devicePoliciesError = $state('');
  let devicePoliciesErrorStatus = $state<number | null>(null);

  // Web access requests state
  let webRequests = $state<ApiWebAccessRequest[]>([]);
  let webRequestsLoading = $state(true);
  let webRequestsError = $state('');
  let webRequestsErrorStatus = $state<number | null>(null);
  let requestStatusFilter = $state<'pending' | 'approved' | 'declined' | 'expired' | ''>('');

  // Devices list for device policy tab
  let devices = $state<ApiDevice[]>([]);
  let devicesLoading = $state(false);
  let devicesError = $state('');

  // Categories state
  let categoriesError = $state('');

  // Active tab
  let activeTab = $state<'client' | 'devices' | 'requests'>('client');

  // Modals
  let showClientPolicyModal = $state(false);
  let showDevicePolicyModal = $state(false);
  let selectedDeviceForPolicy = $state<ApiDevice | null>(null);
  let editingDevicePolicy: ApiWebPolicy | null = null;
  let showApproveRequestModal = $state(false);
  let showDeclineRequestModal = $state(false);
  let selectedRequestForAction = $state<ApiWebAccessRequest | null>(null);
  let approveScope = $state<'device' | 'client'>('device');

  // Client policy form state
  let clientPolicyForm = $state({
    mode: 'off' as 'off' | 'audit' | 'block',
    blockList: '' as string,
    allowList: '' as string,
    categories: {} as Record<string, boolean>,
    allowLocalExceptions: false,
  });

  // Device policy form state
  let devicePolicyForm = $state({
    mode: 'off' as 'off' | 'audit' | 'block',
    blockList: '' as string,
    allowList: '' as string,
    categories: {} as Record<string, boolean>,
    allowLocalExceptions: false,
  });

  // Category presets
  let categoryPresets = $state<Array<{ id: string; label: string; description: string }>>([]);

  const tabs = [
    { id: 'client', label: 'Client policy' },
    { id: 'devices', label: 'Device policies' },
    { id: 'requests', label: 'Access requests' },
  ];

  function handleTabChange(id: string): void {
    activeTab = id as 'client' | 'devices' | 'requests';
  }

  onMount(() => {
    void loadClientPolicy();
    void loadWebRequests();
    void loadDevices();
    void loadCategories();
  });

  async function loadClientPolicy(): Promise<void> {
    clientPolicyLoading = true;
    clientPolicyError = '';
    try {
      clientPolicy = await ruruApi.getClientWebPolicy(client.id);
      applyPolicyToForm(clientPolicy, clientPolicyForm);
    } catch (err) {
      const e = err as Error & { status?: number };
      clientPolicyError = e instanceof Error ? e.message : 'Could not load client web policy.';
      clientPolicyErrorStatus = e.status ?? null;
    } finally {
      clientPolicyLoading = false;
    }
  }

  async function loadDevicePolicies(): Promise<void> {
    devicePoliciesLoading = true;
    devicePoliciesError = '';
    try {
      const res = await ruruApi.listClientWebPolicies(client.id);
      devicePolicies = res.policies ?? [];
    } catch (err) {
      const e = err as Error & { status?: number };
      devicePoliciesError = e instanceof Error ? e.message : 'Could not load device policies.';
      devicePoliciesErrorStatus = e.status ?? null;
    } finally {
      devicePoliciesLoading = false;
    }
  }

  async function loadDevices(): Promise<void> {
    devicesLoading = true;
    devicesError = '';
    try {
      const res = await ruruApi.listDevices(client.id);
      devices = res.devices ?? [];
    } catch (err) {
      const e = err as Error & { status?: number };
      devicesError = e instanceof Error ? e.message : 'Could not load devices.';
    } finally {
      devicesLoading = false;
    }
  }

  async function loadCategories(): Promise<void> {
    categoriesError = '';
    try {
      const res = await ruruApi.getWebPolicyCategories();
      categoryPresets = res.categories ?? [];
    } catch (err) {
      categoriesError = err instanceof Error ? err.message : 'Could not load category presets.';
      categoryPresets = [
        { id: 'malware', label: 'Malware and phishing (threat feeds)', description: 'Blocks known malicious and phishing domains from threat intelligence feeds' },
        { id: 'phishing', label: 'Phishing and fraud', description: 'Blocks domains associated with phishing and fraud campaigns' },
        { id: 'social_media', label: 'Social media', description: 'Blocks major social media platforms (Facebook, Instagram, TikTok, etc.)' },
        { id: 'video', label: 'Video streaming', description: 'Blocks video streaming sites (YouTube, Netflix, Twitch, etc.)' },
        { id: 'adult', label: 'Adult content', description: 'Blocks adult and explicit content sites' },
        { id: 'gambling', label: 'Gambling and betting', description: 'Blocks gambling and betting sites' },
      ];
    }
  }

  async function loadWebRequests(): Promise<void> {
    webRequestsLoading = true;
    webRequestsError = '';
    try {
      const res = await ruruApi.listWebAccessRequests(client.id, requestStatusFilter || undefined);
      webRequests = res.requests ?? [];
    } catch (err) {
      const e = err as Error & { status?: number };
      webRequestsError = e instanceof Error ? e.message : 'Could not load web access requests.';
      webRequestsErrorStatus = e.status ?? null;
    } finally {
      webRequestsLoading = false;
    }
  }

  function applyPolicyToForm(policy: ApiWebPolicy | null, form: typeof clientPolicyForm): void {
    if (!policy) {
      form.mode = 'off';
      form.blockList = '';
      form.allowList = '';
      form.categories = {};
      form.allowLocalExceptions = false;
      return;
    }
    form.mode = policy.mode;
    form.blockList = policy.block_list.join('\n');
    form.allowList = policy.allow_list.join('\n');
    form.categories = { ...policy.categories };
    form.allowLocalExceptions = policy.allow_local_exceptions;
  }

  function parseDomainList(text: string): string[] {
    return text
      .split('\n')
      .map((line) => line.trim().toLowerCase())
      .filter((line) => line.length > 0 && !line.startsWith('#'));
  }

  function validateDomainList(list: string[]): string | null {
    if (list.length > 5000) {
      return 'Maximum 5,000 entries allowed';
    }
    for (const domain of list) {
      if (domain.length > 253) {
        return `Domain too long: ${domain}`;
      }
      if (domain.includes('..') || domain.startsWith('.') || domain.endsWith('.')) {
        return `Invalid domain format: ${domain}`;
      }
    }
    return null;
  }

  async function saveClientPolicy(): Promise<void> {
    if (!clientPolicy) return;

    const blockList = parseDomainList(clientPolicyForm.blockList);
    const allowList = parseDomainList(clientPolicyForm.allowList);

    const blockError = validateDomainList(blockList);
    if (blockError) {
      alert(blockError);
      return;
    }
    const allowError = validateDomainList(allowList);
    if (allowError) {
      alert(allowError);
      return;
    }

    try {
      await ruruApi.upsertClientWebPolicy(client.id, {
        mode: clientPolicyForm.mode,
        feeds: clientPolicy?.feeds ?? [],
        block_list: blockList,
        allow_list: allowList,
        categories: clientPolicyForm.categories,
        allow_local_exceptions: clientPolicyForm.allowLocalExceptions,
        version: clientPolicy.version,
      });
      showClientPolicyModal = false;
      await loadClientPolicy();
    } catch (err) {
      alert(err instanceof Error ? err.message : 'Failed to save client web policy.');
    }
  }

  async function saveDevicePolicy(): Promise<void> {
    if (!selectedDeviceForPolicy || !editingDevicePolicy) return;

    const blockList = parseDomainList(devicePolicyForm.blockList);
    const allowList = parseDomainList(devicePolicyForm.allowList);

    const blockError = validateDomainList(blockList);
    if (blockError) {
      alert(blockError);
      return;
    }
    const allowError = validateDomainList(allowList);
    if (allowError) {
      alert(allowError);
      return;
    }

    try {
      await ruruApi.upsertDeviceWebPolicy(client.id, selectedDeviceForPolicy.id, {
        mode: devicePolicyForm.mode,
        feeds: editingDevicePolicy.feeds ?? [],
        block_list: blockList,
        allow_list: allowList,
        categories: devicePolicyForm.categories,
        allow_local_exceptions: devicePolicyForm.allowLocalExceptions,
        version: editingDevicePolicy.version,
      });
      showDevicePolicyModal = false;
      await loadDevicePolicies();
    } catch (err) {
      alert(err instanceof Error ? err.message : 'Failed to save device web policy.');
    }
  }

  function openClientPolicyModal(): void {
    applyPolicyToForm(clientPolicy, clientPolicyForm);
    showClientPolicyModal = true;
  }

  function openDevicePolicyModal(device: ApiDevice): void {
    selectedDeviceForPolicy = device;
    const existingPolicy = devicePolicies.find((p) => p.device_id === device.id && p.scope === 'device');
    editingDevicePolicy = existingPolicy ?? {
      id: '',
      client_id: client.id,
      device_id: device.id,
      scope: 'device',
      mode: 'off',
      feeds: [],
      block_list: [],
      allow_list: [],
      categories: {},
      allow_local_exceptions: false,
      version: 0,
      updated_by: '',
      updated_at: new Date().toISOString(),
    };
    applyPolicyToForm(editingDevicePolicy, devicePolicyForm);
    showDevicePolicyModal = true;
  }

  async function confirmApproveRequest(): Promise<void> {
    if (!selectedRequestForAction) return;
    const expiresDays = approveScope === 'device' ? 7 : 30;
    try {
      await ruruApi.approveWebAccessRequest(client.id, selectedRequestForAction.id, { scope: approveScope, expires_days: expiresDays });
      showApproveRequestModal = false;
      selectedRequestForAction = null;
      await loadWebRequests();
    } catch (err) {
      alert(err instanceof Error ? err.message : 'Failed to approve request.');
    }
  }

  async function confirmDeclineRequest(): Promise<void> {
    if (!selectedRequestForAction) return;
    try {
      await ruruApi.declineWebAccessRequest(client.id, selectedRequestForAction.id);
      showDeclineRequestModal = false;
      selectedRequestForAction = null;
      await loadWebRequests();
    } catch (err) {
      alert(err instanceof Error ? err.message : 'Failed to decline request.');
    }
  }

  function handleApproveClick(id: string): void {
    const req = webRequests.find((r) => r.id === id);
    if (req) {
      selectedRequestForAction = req;
      approveScope = 'device';
      showApproveRequestModal = true;
    }
  }

  function handleDeclineClick(id: string): void {
    const req = webRequests.find((r) => r.id === id);
    if (req) {
      selectedRequestForAction = req;
      showDeclineRequestModal = true;
    }
  }

  function getModePill(mode: string): { tone: 'good' | 'warning' | 'critical' | 'info'; label: string } {
    switch (mode) {
      case 'block': return { tone: 'good', label: 'Block' };
      case 'audit': return { tone: 'warning', label: 'Audit only' };
      case 'off': return { tone: 'info', label: 'Off' };
      default: return { tone: 'info', label: mode };
    }
  }
</script>

{#if clientPolicyLoading}
  <PageHeader title="Web filtering" detail="Block and allow lists, categories, and access requests per Client and device." {help} />
  <div class="glass-skeleton-grid">
    <Card><Skeleton lines={3} label="Loading client policy" /></Card>
    <Card><Skeleton lines={3} label="Loading device policies" /></Card>
    <Card><Skeleton lines={3} label="Loading access requests" /></Card>
  </div>
{:else if clientPolicyError}
  <PageHeader title="Web filtering" detail="Block and allow lists, categories, and access requests per Client and device." {help} />
  <Card><LoadError status={clientPolicyErrorStatus} message={clientPolicyError} onRetry={loadClientPolicy} /></Card>
{:else}
  <PageHeader title="Web filtering" detail="Block and allow lists, categories, and access requests per Client and device." {help} />

  <Tabs tabs={tabs} active={activeTab} onchange={handleTabChange} />

  {#if activeTab === 'client'}
    <div class="glass-tab-content">
      <Card>
        <div class="glass-policy-header">
          <div>
            <h3>Client-wide web filtering policy</h3>
            <p class="glass-muted">Applies to all devices in your Company unless overridden by a device policy.</p>
          </div>
          <div class="glass-policy-status">
            <StatusPill tone={getModePill(clientPolicy?.mode ?? 'off').tone}>{getModePill(clientPolicy?.mode ?? 'off').label}</StatusPill>
          </div>
        </div>
        <div class="glass-policy-summary">
          <div class="glass-summary-item">
            <span class="glass-summary-label">Block list</span>
            <span class="glass-summary-value">{clientPolicy?.block_list.length ?? 0} entries</span>
          </div>
          <div class="glass-summary-item">
            <span class="glass-summary-label">Allow list</span>
            <span class="glass-summary-value">{clientPolicy?.allow_list.length ?? 0} entries</span>
          </div>
          <div class="glass-summary-item">
            <span class="glass-summary-label">Active categories</span>
            <span class="glass-summary-value">
              {clientPolicy ? Object.entries(clientPolicy.categories).filter(([, v]) => v).length : 0} of {categoryPresets.length}
            </span>
          </div>
          <div class="glass-summary-item">
            <span class="glass-summary-label">Local exceptions</span>
            <span class="glass-summary-value">{clientPolicy?.allow_local_exceptions ? 'Allowed' : 'Not allowed'}</span>
          </div>
        </div>
        <div class="glass-policy-actions">
          <Button variant="secondary" onclick={openClientPolicyModal}>Edit policy</Button>
        </div>
      </Card>

      {#if clientPolicy && (clientPolicy.block_list.length > 0 || clientPolicy.allow_list.length > 0)}
        <Card>
          <h3 class="glass-card-heading">Block list</h3>
          <div class="glass-domain-list">
            {#each clientPolicy.block_list as domain (domain)}
              <span class="glass-domain-tag glass-domain-block">{domain}</span>
            {/each}
          </div>
        </Card>

        <Card>
          <h3 class="glass-card-heading">Allow list</h3>
          <div class="glass-domain-list">
            {#each clientPolicy.allow_list as domain (domain)}
              <span class="glass-domain-tag glass-domain-allow">{domain}</span>
            {/each}
          </div>
        </Card>
      {/if}

      <Card>
        <h3 class="glass-card-heading">Category presets</h3>
        <p class="glass-muted">Toggle categories to block entire groups of sites. Categories use vetted open lists (license verified).</p>
        {#if categoriesError}
          <div class="glass-notice glass-notice--warning" role="alert">{categoriesError} <Button variant="secondary" onclick={loadCategories}>Try again</Button></div>
        {/if}
        <div class="glass-category-grid">
          {#each categoryPresets as preset (preset.id)}
            <label class="glass-category-card">
              <input
                type="checkbox"
                checked={clientPolicy?.categories[preset.id] ?? false}
                disabled
              />
              <div class="glass-category-info">
                <span class="glass-category-name">{preset.label}</span>
                <span class="glass-category-desc">{preset.description}</span>
              </div>
            </label>
          {/each}
        </div>
      </Card>
    </div>
  {:else if activeTab === 'devices'}
    <div class="glass-tab-content">
      <Card>
        <div class="glass-section-header">
          <h3>Device-specific web filtering policies</h3>
          <p class="glass-muted">Override the client policy for individual devices. Devices without an override inherit the client policy.</p>
        </div>
        <div class="glass-actions">
          {#if devicesLoading}
            <Button disabled>Loading devices...</Button>
          {:else if devicesError}
            <span class="glass-text-danger">{devicesError} <Button variant="secondary" onclick={loadDevices}>Try again</Button></span>
          {:else}
            <Button variant="secondary" onclick={() => {}}>Add device override</Button>
          {/if}
        </div>
      </Card>

      {#if devicePoliciesLoading}
        <div class="glass-skeleton-grid">
          {#each Array(3) as _, i (i)}
            <Card><Skeleton lines={2} label="Loading device policy" /></Card>
          {/each}
        </div>
      {:else if devicePoliciesError}
        <Card><LoadError status={devicePoliciesErrorStatus} message={devicePoliciesError} onRetry={loadDevicePolicies} /></Card>
      {:else if devicePolicies.filter(p => p.scope === 'device' && p.device_id).length === 0}
        <Card><EmptyState title="No device overrides" detail="All devices are using the client policy. Click 'Add device override' to create an exception for a specific device." /></Card>
      {:else}
        <div class="glass-device-policies-grid">
          {#each devicePolicies as policy (policy.id)}
            {#if policy.scope === 'device' && policy.device_id}
              <Card>
                <div class="glass-device-policy-header">
                  <div class="glass-device-info">
                    <h4 class="glass-device-name">{devices.find((d) => d.id === policy.device_id)?.hostname ?? policy.device_id}</h4>
                    <span class="glass-device-id">{policy.device_id}</span>
                  </div>
                  <StatusPill tone={getModePill(policy.mode).tone}>{getModePill(policy.mode).label}</StatusPill>
                </div>
                <div class="glass-device-policy-summary">
                  <span>Block: {policy.block_list.length}</span>
                  <span>Allow: {policy.allow_list.length}</span>
                  <span>Categories: {Object.entries(policy.categories).filter(([, v]) => v).length}</span>
                </div>
                <div class="glass-device-policy-actions">
                  <Button variant="secondary" onclick={() => openDevicePolicyModal(devices.find((d) => d.id === policy.device_id)!)}>
                    Edit
                  </Button>
                </div>
              </Card>
            {/if}
          {/each}
        </div>
      {/if}
    </div>
  {:else if activeTab === 'requests'}
    <div class="glass-tab-content">
      <Card>
        <div class="glass-section-header">
          <h3>Web access requests</h3>
          <p class="glass-muted">Requests from users on managed devices to access blocked sites. Business devices cannot self-approve; an admin must review each request.</p>
        </div>
        <div class="glass-filter-bar">
          <Select id="request-status-filter" label="Filter by status" options={[
            { value: '', label: 'All statuses' },
            { value: 'pending', label: 'Pending' },
            { value: 'approved', label: 'Approved' },
            { value: 'declined', label: 'Declined' },
            { value: 'expired', label: 'Expired' },
          ]} bind:value={requestStatusFilter} onchange={loadWebRequests} />
        </div>
      </Card>

      {#if webRequestsLoading}
        <div class="glass-skeleton-grid">
          {#each Array(5) as _, i (i)}
            <Card><Skeleton lines={2} label="Loading request" /></Card>
          {/each}
        </div>
      {:else if webRequestsError}
        <Card><LoadError status={webRequestsErrorStatus} message={webRequestsError} onRetry={loadWebRequests} /></Card>
      {:else if webRequests.length === 0}
        <Card><EmptyState title="No access requests" detail="No web access requests match the current filter." /></Card>
      {:else}
        <Card>
          <div class="glass-requests-table-wrap">
            <Table
              columns={[
                { key: 'domain', label: 'Domain', sortable: false },
                { key: 'source', label: 'Source', sortable: false },
                { key: 'reason', label: 'Reason', sortable: false },
                { key: 'status', label: 'Status', sortable: false, nowrap: true },
                { key: 'requested', label: 'Requested', sortable: false, nowrap: true },
                { key: 'actions', label: 'Actions', sortable: false },
              ]}
              rows={webRequests.map((req) => ({
                id: req.id,
                domain: req.domain,
                source: req.source,
                reason: req.reason ?? '',
                status: req.status,
                requested: new Date(req.created_at).toLocaleString(),
                requester: req.requester,
                device_hostname: req.device_hostname ?? req.device_id,
                device_id: req.device_id,
              }))}
              caption="Web access requests with domain, source, reason, status, requested time, and actions"
            >
              {#snippet cell(row, col)}
                {#if col === 'domain'}
                  <div>
                    <strong>{row.domain}</strong>
                    <br />
                    <small class="glass-muted">{row.requester} on {row.device_hostname}</small>
                  </div>
                {:else if col === 'status'}
                  {#if row.status === 'pending'}
                    <StatusPill tone="warning">Pending</StatusPill>
                  {:else if row.status === 'approved'}
                    <StatusPill tone="protected">Approved</StatusPill>
                  {:else if row.status === 'declined'}
                    <StatusPill tone="danger">Declined</StatusPill>
                  {:else if row.status === 'expired'}
                    <StatusPill tone="info">Expired</StatusPill>
                  {:else}
                    <StatusPill tone="info">{row.status}</StatusPill>
                  {/if}
                {:else if col === 'actions'}
                  {#if row.status === 'pending'}
                    <Button variant="primary" onclick={() => handleApproveClick(String(row.id))}>Approve</Button>
                    <Button variant="secondary" onclick={() => handleDeclineClick(String(row.id))}>Decline</Button>
                  {:else}
                    <span class="glass-text-muted">—</span>
                  {/if}
                {:else}
                  {row[col] ?? ''}
                {/if}
              {/snippet}
            </Table>
          </div>
        </Card>
      {/if}
    </div>
  {/if}
{/if}

{#if showClientPolicyModal}
  <Modal title="Edit client web filtering policy" open={showClientPolicyModal} onclose={() => showClientPolicyModal = false}>
    <div class="glass-modal-content">
      <div class="glass-form-field">
        <Select id="client-policy-mode" label="Mode" options={[
          { value: 'off', label: 'Off — no web filtering' },
          { value: 'audit', label: 'Audit only — log blocks but allow access' },
          { value: 'block', label: 'Block — prevent access to blocked sites' },
        ]} bind:value={clientPolicyForm.mode} tip="Off disables web filtering entirely. Audit mode logs what would be blocked but allows access. Block mode enforces the block and allow lists and categories." />
      </div>

      <div class="glass-form-field">
        <Textarea id="client-policy-block-list" label="Block list" bind:value={clientPolicyForm.blockList} rows={6} placeholder="example.com&#10;bad-site.net&#10;malware.example.org" tip="One domain per line. Subdomains are included. Maximum 5,000 entries." />
        <p class="glass-field-hint">{clientPolicyForm.blockList.split('\n').filter((l) => l.trim()).length} domains</p>
      </div>

      <div class="glass-form-field">
        <Textarea id="client-policy-allow-list" label="Allow list" bind:value={clientPolicyForm.allowList} rows={6} placeholder="trusted-site.com&#10;internal.corp.example.com" tip="One domain per line. Allow list entries override block list and category blocks. Maximum 5,000 entries." />
        <p class="glass-field-hint">{clientPolicyForm.allowList.split('\n').filter((l) => l.trim()).length} domains</p>
      </div>

      <fieldset class="glass-form-field">
        <legend>Category presets</legend>
        {#if categoriesError}
          <div class="glass-notice glass-notice--warning" role="alert">{categoriesError} <Button variant="secondary" onclick={loadCategories}>Try again</Button></div>
        {/if}
        <div class="glass-category-grid glass-modal-categories">
          {#each categoryPresets as preset (preset.id)}
            <label class="glass-category-card">
              <input
                type="checkbox"
                bind:checked={clientPolicyForm.categories[preset.id]}
              />
              <div class="glass-category-info">
                <span class="glass-category-name">{preset.label}</span>
                <span class="glass-category-desc">{preset.description}</span>
              </div>
            </label>
          {/each}
        </div>
      </fieldset>

      <div class="glass-form-field">
        <label>
          <input type="checkbox" bind:checked={clientPolicyForm.allowLocalExceptions} />
          Allow local exceptions (Home edition only)
          <InfoTip text="When enabled, users on Home edition devices can approve blocked sites locally with Windows Hello. This setting is ignored for Business/MSP tenants." />
        </label>
      </div>

      <div class="glass-modal-actions">
        <Button variant="secondary" onclick={() => showClientPolicyModal = false}>Cancel</Button>
        <Button variant="primary" onclick={saveClientPolicy}>Save policy</Button>
      </div>
    </div>
  </Modal>
{/if}

{#if showDevicePolicyModal}
  <Modal title="Edit device web filtering policy" open={showDevicePolicyModal} onclose={() => showDevicePolicyModal = false}>
    <div class="glass-modal-content">
      <p class="glass-muted">Editing policy for <strong>{selectedDeviceForPolicy?.hostname}</strong>. This overrides the client policy for this device only.</p>

      <div class="glass-form-field">
        <Select id="device-policy-mode" label="Mode" options={[
          { value: 'off', label: 'Off — no web filtering' },
          { value: 'audit', label: 'Audit only — log blocks but allow access' },
          { value: 'block', label: 'Block — prevent access to blocked sites' },
        ]} bind:value={devicePolicyForm.mode} />
      </div>

      <div class="glass-form-field">
        <Textarea id="device-policy-block-list" label="Block list" bind:value={devicePolicyForm.blockList} rows={6} placeholder="example.com&#10;bad-site.net" tip="One domain per line. Subdomains are included. Maximum 5,000 entries." />
        <p class="glass-field-hint">{devicePolicyForm.blockList.split('\n').filter((l) => l.trim()).length} domains</p>
      </div>

      <div class="glass-form-field">
        <Textarea id="device-policy-allow-list" label="Allow list" bind:value={devicePolicyForm.allowList} rows={6} placeholder="trusted-site.com" tip="One domain per line. Allow list entries override block list and category blocks. Maximum 5,000 entries." />
        <p class="glass-field-hint">{devicePolicyForm.allowList.split('\n').filter((l) => l.trim()).length} domains</p>
      </div>

      <fieldset class="glass-form-field">
        <legend>Category presets</legend>
        {#if categoriesError}
          <div class="glass-notice glass-notice--warning" role="alert">{categoriesError} <Button variant="secondary" onclick={loadCategories}>Try again</Button></div>
        {/if}
        <div class="glass-category-grid glass-modal-categories">
          {#each categoryPresets as preset (preset.id)}
            <label class="glass-category-card">
              <input
                type="checkbox"
                bind:checked={devicePolicyForm.categories[preset.id]}
              />
              <div class="glass-category-info">
                <span class="glass-category-name">{preset.label}</span>
                <span class="glass-category-desc">{preset.description}</span>
              </div>
            </label>
          {/each}
        </div>
      </fieldset>

      <div class="glass-form-field">
        <label>
          <input type="checkbox" bind:checked={devicePolicyForm.allowLocalExceptions} />
          Allow local exceptions (Home edition only)
        </label>
      </div>

      <div class="glass-modal-actions">
        <Button variant="secondary" onclick={() => showDevicePolicyModal = false}>Cancel</Button>
        <Button variant="primary" onclick={saveDevicePolicy}>Save policy</Button>
      </div>
    </div>
  </Modal>
{/if}

{#if showApproveRequestModal}
  <Modal title="Approve web access request" open={showApproveRequestModal} onclose={() => { showApproveRequestModal = false; selectedRequestForAction = null; }}>
    <div class="glass-modal-content">
      <p class="glass-muted">Approve access to <strong>{selectedRequestForAction?.domain}</strong> requested by <strong>{selectedRequestForAction?.requester}</strong> on <strong>{selectedRequestForAction?.device_hostname ?? selectedRequestForAction?.device_id}</strong>.</p>
      <div class="glass-form-field">
        <span id="approve-scope-label">Scope</span>
        <InfoTip text="Device scope expires in 7 days. Client scope expires in 30 days." />
        <div class="glass-radio-group" aria-labelledby="approve-scope-label">
          <label>
            <input type="radio" name="approve-scope" bind:group={approveScope} value="device" />
            Approve for this device only (7 days)
          </label>
          <label>
            <input type="radio" name="approve-scope" bind:group={approveScope} value="client" />
            Approve for the entire Client (30 days)
          </label>
        </div>
      </div>
      <div class="glass-modal-actions">
        <Button variant="secondary" onclick={() => { showApproveRequestModal = false; selectedRequestForAction = null; }}>Cancel</Button>
        <Button variant="primary" onclick={confirmApproveRequest}>Approve</Button>
      </div>
    </div>
  </Modal>
{/if}

{#if showDeclineRequestModal}
  <Modal title="Decline web access request" open={showDeclineRequestModal} onclose={() => { showDeclineRequestModal = false; selectedRequestForAction = null; }}>
    <div class="glass-modal-content">
      <p class="glass-muted">Decline access to <strong>{selectedRequestForAction?.domain}</strong> requested by <strong>{selectedRequestForAction?.requester}</strong> on <strong>{selectedRequestForAction?.device_hostname ?? selectedRequestForAction?.device_id}</strong>?</p>
      <div class="glass-modal-actions">
        <Button variant="secondary" onclick={() => { showDeclineRequestModal = false; selectedRequestForAction = null; }}>Cancel</Button>
        <Button variant="primary" onclick={confirmDeclineRequest}>Decline</Button>
      </div>
    </div>
  </Modal>
{/if}

<style>
  .glass-skeleton-grid {
    display: grid;
    gap: var(--glass-space-4);
    grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
  }
  .glass-policy-header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: var(--glass-space-4);
    margin-bottom: var(--glass-space-4);
  }
  .glass-policy-status {
    flex-shrink: 0;
  }
  .glass-muted {
    color: var(--glass-text-muted);
    font-size: var(--glass-type-xs);
  }
  .glass-policy-summary {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: var(--glass-space-4);
    padding: var(--glass-space-4);
    border-radius: var(--glass-radius-sm);
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    background: var(--glass-surface-fill);
    backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    -webkit-backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    margin-bottom: var(--glass-space-4);
  }
  .glass-summary-item {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .glass-summary-label {
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
    text-transform: uppercase;
    letter-spacing: 0.02em;
  }
  .glass-summary-value {
    font-size: var(--glass-type-base);
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-primary);
  }
  .glass-policy-actions {
    display: flex;
    gap: var(--glass-space-2);
    padding-top: var(--glass-space-4);
    border-top: 1px solid rgba(255, 255, 255, 0.08);
  }
  .glass-card-heading {
    margin: 0 0 var(--glass-space-3);
    font-size: var(--glass-type-md);
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-primary);
  }
  .glass-domain-list {
    display: flex;
    flex-wrap: wrap;
    gap: var(--glass-space-2);
    margin-top: var(--glass-space-3);
  }
  .glass-domain-tag {
    display: inline-flex;
    align-items: center;
    padding: var(--glass-space-1) var(--glass-space-2);
    font-size: var(--glass-type-xs);
    font-family: monospace;
    border-radius: var(--glass-radius-sm);
    color: var(--glass-text-primary);
  }
  .glass-domain-block {
    background: var(--glass-status-danger-bg);
    color: var(--glass-status-danger);
    border: 1px solid var(--glass-status-danger-border);
  }
  .glass-domain-allow {
    background: var(--glass-status-protected-bg);
    color: var(--glass-status-protected);
    border: 1px solid var(--glass-status-protected-border);
  }
  .glass-category-grid {
    display: grid;
    gap: var(--glass-space-3);
    grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
    margin-top: var(--glass-space-3);
  }
  .glass-category-card {
    display: flex;
    gap: var(--glass-space-3);
    align-items: flex-start;
    padding: var(--glass-space-3);
    border-radius: var(--glass-radius-sm);
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    background: var(--glass-surface-fill);
    backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    -webkit-backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    cursor: pointer;
  }
  .glass-category-card input {
    margin-top: 2px;
    flex-shrink: 0;
  }
  .glass-category-info {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .glass-category-name {
    font-weight: var(--glass-weight-semibold);
    font-size: var(--glass-type-base);
    color: var(--glass-text-primary);
  }
  .glass-category-desc {
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
  }
  .glass-section-header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: var(--glass-space-4);
    margin-bottom: var(--glass-space-4);
  }
  .glass-actions {
    display: flex;
    gap: var(--glass-space-2);
  }
  .glass-device-policies-grid {
    display: grid;
    gap: var(--glass-space-4);
    grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
  }
  .glass-device-policy-header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: var(--glass-space-3);
    margin-bottom: var(--glass-space-3);
  }
  .glass-device-name {
    margin: 0 0 2px;
    font-size: var(--glass-type-base);
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-primary);
  }
  .glass-device-id {
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
    font-family: monospace;
  }
  .glass-device-policy-summary {
    display: flex;
    gap: var(--glass-space-4);
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
    margin-bottom: var(--glass-space-3);
  }
  .glass-device-policy-actions {
    display: flex;
    gap: var(--glass-space-2);
    padding-top: var(--glass-space-3);
    border-top: 1px solid rgba(255, 255, 255, 0.08);
  }
  .glass-filter-bar {
    display: flex;
    gap: var(--glass-space-3);
    align-items: center;
    margin-top: var(--glass-space-3);
    padding-top: var(--glass-space-3);
    border-top: 1px solid rgba(255, 255, 255, 0.08);
  }
  .glass-tab-content {
    margin-top: var(--glass-space-4);
  }
  .glass-text-danger {
    color: var(--glass-status-danger);
    display: flex;
    align-items: center;
    gap: var(--glass-space-2);
  }
  .glass-modal-content {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-4);
  }
  .glass-form-field {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-1);
  }
  .glass-form-field label {
    font-weight: var(--glass-weight-medium);
    font-size: var(--glass-type-base);
    display: flex;
    align-items: center;
    gap: var(--glass-space-1);
  }
  .glass-field-hint {
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
    margin: var(--glass-space-1) 0 0;
  }
  .glass-modal-categories {
    max-height: 300px;
    overflow-y: auto;
  }
  .glass-radio-group {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-2);
  }
  .glass-radio-group label {
    display: flex;
    align-items: center;
    gap: var(--glass-space-2);
    cursor: pointer;
    font-weight: var(--glass-weight-normal);
  }
  .glass-modal-actions {
    display: flex;
    justify-content: flex-end;
    gap: var(--glass-space-2);
    padding-top: var(--glass-space-2);
    border-top: 1px solid rgba(255, 255, 255, 0.08);
    margin-top: var(--glass-space-2);
  }
  .glass-tab-content {
    margin-top: var(--glass-space-4);
  }
  .glass-device-info {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-1);
  }
  .glass-notice {
    padding: var(--glass-space-3) var(--glass-space-4);
    border-radius: var(--glass-radius-sm);
    font-size: var(--glass-type-xs);
    line-height: 1.5;
  }
  .glass-notice--warning {
    background: var(--glass-status-warning-bg);
    border: 1px solid var(--glass-status-warning-border);
    color: var(--glass-status-warning);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-warning-glow);
  }
  .glass-requests-table-wrap {
    overflow-x: auto;
  }
  .glass-tab-content {
    margin-top: var(--glass-space-4);
  }
</style>
