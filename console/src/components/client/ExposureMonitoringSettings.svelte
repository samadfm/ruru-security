<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { ruruApi, type ApiClientDomain, type ApiExternalBreachConnector, type ApiExposureAlert, type ApiDomainCheckResult } from '../../lib/api';
  import { Button, Card, Input, Select, InfoTip, Modal, StatusPill, Table } from '../../lib/ui';
  import type { AuthMeResponse } from '../../lib/api';
  import { onMount } from 'svelte';

  interface Props {
    clientId: string;
    currentAdmin: AuthMeResponse['admin'] | null;
    onSaved: () => Promise<void>;
  }

  let { clientId, currentAdmin, onSaved }: Props = $props();

  const canManage = $derived(
    currentAdmin?.role === 'owner' || currentAdmin?.role === 'msp_admin' || currentAdmin?.role === 'client_admin'
  );

  // Domains
  let domains = $state<ApiClientDomain[]>([]);
  let domainsLoading = $state(true);
  let domainsErr = $state('');

  // Connectors
  let connectors = $state<ApiExternalBreachConnector[]>([]);
  let connectorsLoading = $state(true);
  let connectorsErr = $state('');

  // Alerts
  let alerts = $state<ApiExposureAlert[]>([]);
  let alertsLoading = $state(true);
  let alertsErr = $state('');

  // New domain form
  let showNewDomainModal = $state(false);
  let newDomain = $state('');
  let newDisplayName = $state('');
  let newCheckInterval = $state<'daily' | 'weekly'>('daily');
  let creatingDomain = $state(false);
  let createDomainErr = $state('');

  // New connector form
  let showNewConnectorModal = $state(false);
  let newConnectorType = $state<'hibp' | 'hudsonrock'>('hibp');
  let newConnectorName = $state('');
  let newConnectorApiKey = $state('');
  let creatingConnector = $state(false);
  let createConnectorErr = $state('');

  // Scan modal
  let scanningDomain = $state<ApiClientDomain | null>(null);
  let scanResults = $state<ApiDomainCheckResult[]>([]);
  let scanAlerts = $state<ApiExposureAlert[]>([]);
  let scanning = $state(false);
  let scanErr = $state('');

  // Domain details modal
  let selectedDomain = $state<ApiClientDomain | null>(null);
  let domainChecks = $state<ApiDomainCheckResult[]>([]);
  let domainChecksLoading = $state(false);

  async function loadDomains(): Promise<void> {
    domainsLoading = true;
    domainsErr = '';
    try {
      const res = await ruruApi.listClientDomains(clientId);
      domains = res.domains ?? [];
    } catch (e) {
      domainsErr = e instanceof Error ? e.message : 'Failed to load domains.';
    } finally {
      domainsLoading = false;
    }
  }

  async function loadConnectors(): Promise<void> {
    connectorsLoading = true;
    connectorsErr = '';
    try {
      const res = await ruruApi.listExposureConnectors(clientId);
      connectors = res.connectors ?? [];
    } catch (e) {
      connectorsErr = e instanceof Error ? e.message : 'Failed to load connectors.';
    } finally {
      connectorsLoading = false;
    }
  }

  async function loadAlerts(): Promise<void> {
    alertsLoading = true;
    alertsErr = '';
    try {
      const res = await ruruApi.listExposureAlerts(clientId, true, 50);
      alerts = res.alerts ?? [];
    } catch (e) {
      alertsErr = e instanceof Error ? e.message : 'Failed to load alerts.';
    } finally {
      alertsLoading = false;
    }
  }

  async function handleCreateDomain(): Promise<void> {
    if (!newDomain.trim()) return;
    creatingDomain = true;
    createDomainErr = '';
    try {
      await ruruApi.createClientDomain(clientId, {
        domain: newDomain.trim().toLowerCase(),
        display_name: newDisplayName.trim() || undefined,
        check_interval: newCheckInterval,
      });
      showNewDomainModal = false;
      newDomain = '';
      newDisplayName = '';
      newCheckInterval = 'daily';
      await loadDomains();
      await onSaved();
    } catch (e) {
      createDomainErr = e instanceof Error ? e.message : 'Could not create domain.';
    } finally {
      creatingDomain = false;
    }
  }

  async function handleVerifyDomain(domain: ApiClientDomain): Promise<void> {
    try {
      const res = await ruruApi.verifyClientDomain(clientId, domain.id);
      await loadDomains();
      await onSaved();
      alert(res.verified ? 'Domain verified successfully!' : `Verification failed: ${res.record || 'Token not found in DNS'}`);
    } catch (e) {
      alert(e instanceof Error ? e.message : 'Verification failed.');
    }
  }

  async function handleScanDomain(domain: ApiClientDomain): Promise<void> {
    if (domain.verification_status !== 'verified') {
      alert('Domain must be verified before scanning.');
      return;
    }
    scanningDomain = domain;
    scanResults = [];
    scanAlerts = [];
    scanning = true;
    scanErr = '';
    try {
      const res = await ruruApi.scanClientDomain(clientId, domain.id);
      scanResults = res.results ?? [];
      scanAlerts = res.alerts ?? [];
    } catch (e) {
      scanErr = e instanceof Error ? e.message : 'Scan failed.';
    } finally {
      scanning = false;
    }
  }

  async function handleRunCheckNow(domain: ApiClientDomain): Promise<void> {
    if (domain.verification_status !== 'verified') {
      alert('Domain must be verified before scanning.');
      return;
    }
    scanningDomain = domain;
    scanResults = [];
    scanAlerts = [];
    scanning = true;
    scanErr = '';
    try {
      const res = await ruruApi.runExposureCheckNow(clientId, domain.id);
      scanResults = res.results ?? [];
      scanAlerts = res.alerts ?? [];
    } catch (e) {
      scanErr = e instanceof Error ? e.message : 'Check failed.';
    } finally {
      scanning = false;
    }
  }

  async function handleViewDomainChecks(domain: ApiClientDomain): Promise<void> {
    selectedDomain = domain;
    domainChecksLoading = true;
    try {
      const res = await ruruApi.listDomainCheckResults(clientId, domain.id);
      domainChecks = res.checks ?? [];
    } catch (e) {
      console.error('Failed to load domain checks:', e);
    } finally {
      domainChecksLoading = false;
    }
  }

  async function handleCreateConnector(): Promise<void> {
    if (!newConnectorName.trim() || !newConnectorApiKey.trim()) return;
    creatingConnector = true;
    createConnectorErr = '';
    try {
      await ruruApi.createExposureConnector(clientId, {
        connector_type: newConnectorType,
        name: newConnectorName.trim(),
        api_key: newConnectorApiKey.trim(),
      });
      showNewConnectorModal = false;
      newConnectorName = '';
      newConnectorApiKey = '';
      await loadConnectors();
      await onSaved();
    } catch (e) {
      createConnectorErr = e instanceof Error ? e.message : 'Could not create connector.';
    } finally {
      creatingConnector = false;
    }
  }

  async function handleTestConnector(connector: ApiExternalBreachConnector): Promise<void> {
    try {
      const res = await ruruApi.testExposureConnector(clientId, connector.id);
      alert(res.success ? `Test successful: ${res.breach_count ?? 0} breaches found` : `Test failed: ${res.error}`);
      await loadConnectors();
    } catch (e) {
      alert(e instanceof Error ? e.message : 'Test failed.');
    }
  }

  async function handleAcknowledgeAlert(exposureAlert: ApiExposureAlert): Promise<void> {
    try {
      await ruruApi.acknowledgeExposureAlert(clientId, exposureAlert.id);
      await loadAlerts();
      await onSaved();
    } catch (e) {
      alert(e instanceof Error ? e.message : 'Could not acknowledge alert.');
    }
  }

  async function handleDeleteDomain(domain: ApiClientDomain): Promise<void> {
    if (!confirm(`Delete domain ${domain.domain}? This will remove all check results and alerts.`)) return;
    try {
      await ruruApi.deleteClientDomain(clientId, domain.id);
      await loadDomains();
      await onSaved();
    } catch (e) {
      alert(e instanceof Error ? e.message : 'Could not delete domain.');
    }
  }

  async function handleDeleteConnector(connector: ApiExternalBreachConnector): Promise<void> {
    if (!confirm(`Delete connector ${connector.name}?`)) return;
    try {
      await ruruApi.deleteExposureConnector(clientId, connector.id);
      await loadConnectors();
      await onSaved();
    } catch (e) {
      alert(e instanceof Error ? e.message : 'Could not delete connector.');
    }
  }

  // Domain rows for Table
  interface DomainRow {
    id: string;
    domain: string;
    display_name: string;
    verification_status: string;
    last_check_at: string;
    next_check_at: string;
    check_interval: string;
  }

  const domainRows = $derived<DomainRow[]>(domains.map((d) => ({
    id: d.id,
    domain: d.domain,
    display_name: d.display_name ?? '',
    verification_status: d.verification_status,
    last_check_at: d.last_check_at ?? '',
    next_check_at: d.next_check_at ?? '',
    check_interval: d.check_interval ?? 'daily',
  })));

  const domainColumns = [
    { key: 'domain', label: 'Domain', sortable: true },
    { key: 'verification_status', label: 'Status', sortable: true },
    { key: 'check_interval', label: 'Check interval', sortable: true },
    { key: 'last_check_at', label: 'Last check', sortable: true },
    { key: 'next_check_at', label: 'Next check', sortable: true },
    { key: 'actions', label: 'Actions', sortable: false },
  ];

  // Connector rows for Table
  interface ConnectorRow {
    id: string;
    name: string;
    connector_type: string;
    enabled: boolean;
    last_used_at: string;
  }

  const connectorRows = $derived<ConnectorRow[]>(connectors.map((c) => ({
    id: c.id,
    name: c.name,
    connector_type: c.connector_type,
    enabled: c.enabled,
    last_used_at: c.last_used_at ?? '',
  })));

  const connectorColumns = [
    { key: 'name', label: 'Name', sortable: true },
    { key: 'connector_type', label: 'Type', sortable: true },
    { key: 'enabled', label: 'Enabled', sortable: true },
    { key: 'last_used_at', label: 'Last used', sortable: true },
    { key: 'actions', label: 'Actions', sortable: false },
  ];

  // Alert rows for Table
  interface AlertRow {
    id: string;
    alert_type: string;
    severity: string;
    title: string;
    acknowledged: boolean;
    created_at: string;
  }

  const alertRows = $derived<AlertRow[]>(alerts.map((a) => ({
    id: a.id,
    alert_type: a.alert_type.replace(/_/g, ' '),
    severity: a.severity,
    title: a.title,
    acknowledged: a.acknowledged,
    created_at: a.created_at,
  })));

  const alertColumns = [
    { key: 'alert_type', label: 'Type', sortable: true },
    { key: 'severity', label: 'Severity', sortable: true },
    { key: 'title', label: 'Title', sortable: true },
    { key: 'acknowledged', label: 'Acknowledged', sortable: true },
    { key: 'created_at', label: 'Created', sortable: true, nowrap: true },
    { key: 'actions', label: 'Actions', sortable: false },
  ];

  // Scan result rows
  interface ScanResultRow {
    id: string;
    check_type: string;
    status: string;
    summary: string;
  }

  const scanResultRows = $derived<ScanResultRow[]>(scanResults.map((r) => ({
    id: r.id,
    check_type: r.check_type.replace(/_/g, ' '),
    status: r.status,
    summary: JSON.stringify(r.summary, null, 2),
  })));

  const scanResultColumns = [
    { key: 'check_type', label: 'Check', sortable: true },
    { key: 'status', label: 'Status', sortable: true, nowrap: true },
    { key: 'summary', label: 'Summary', sortable: false },
  ];

  // Scan alert rows
  interface ScanAlertRow {
    id: string;
    alert_type: string;
    severity: string;
    title: string;
  }

  const scanAlertRows = $derived<ScanAlertRow[]>(scanAlerts.map((a) => ({
    id: a.id,
    alert_type: a.alert_type.replace(/_/g, ' '),
    severity: a.severity,
    title: a.title,
  })));

  const scanAlertColumns = [
    { key: 'alert_type', label: 'Type', sortable: true },
    { key: 'severity', label: 'Severity', sortable: true },
    { key: 'title', label: 'Title', sortable: true },
  ];

  // Domain check history rows
  interface DomainCheckRow {
    id: string;
    check_type: string;
    status: string;
    started_at: string;
    completed_at: string;
    summary: string;
  }

  const domainCheckRows = $derived<DomainCheckRow[]>(domainChecks.map((r) => ({
    id: r.id,
    check_type: r.check_type.replace(/_/g, ' '),
    status: r.status,
    started_at: r.started_at,
    completed_at: r.completed_at ?? '',
    summary: JSON.stringify(r.summary, null, 2),
  })));

  const domainCheckColumns = [
    { key: 'check_type', label: 'Check', sortable: true },
    { key: 'status', label: 'Status', sortable: true, nowrap: true },
    { key: 'started_at', label: 'Started', sortable: true, nowrap: true },
    { key: 'completed_at', label: 'Completed', sortable: true, nowrap: true },
    { key: 'summary', label: 'Summary', sortable: false },
  ];

  onMount(() => {
    loadDomains();
    loadConnectors();
    loadAlerts();
  });
</script>

<Card heading="External exposure monitoring">
  <p class="card-desc">Monitor Company domains for certificate transparency subdomains, look-alike domains, DNS/email security, TLS configuration, and breach data from public sources. Domains must be verified via a DNS TXT record before any checks run.</p>

  <!-- Domains Section -->
  <section class="settings-section">
    <div class="section-header">
      <h3>Monitored domains</h3>
      {#if canManage}
        <Button variant="secondary" onclick={() => showNewDomainModal = true}>Add domain</Button>
      {/if}
    </div>
    {#if canManage}
      <p class="section-help">Add a domain to monitor for certificate transparency subdomains, look-alike domains, DNS and email security, TLS configuration, and breach data from public sources. The domain must be verified via a DNS TXT record before any checks run.</p>
    {/if}

    {#if domainsLoading}
      <p class="glass-muted">Loading domains...</p>
    {:else if domainsErr}
      <div class="glass-notice glass-notice--warning" role="alert">{domainsErr}</div>
    {:else if domains.length === 0}
      <div class="glass-notice">
        No domains configured. Add a domain to start monitoring.
      </div>
    {:else}
      <Table
        columns={domainColumns}
        rows={domainRows as unknown as Record<string, string | number>[]}
        caption="Monitored domains for your Company"
      >
        {#snippet cell(row, key)}
          {#if key === 'domain'}
            <strong>{String(row.domain)}</strong>
            {#if String(row.display_name)}
              <br><span class="glass-muted">{String(row.display_name)}</span>
            {/if}
          {:else if key === 'verification_status'}
            {#if String(row.verification_status) === 'verified'}
              <StatusPill tone="good">Verified</StatusPill>
            {:else if String(row.verification_status) === 'pending'}
              <StatusPill tone="info">Pending verification</StatusPill>
            {:else if String(row.verification_status) === 'failed'}
              <StatusPill tone="critical">Verification failed</StatusPill>
            {:else if String(row.verification_status) === 'expired'}
              <StatusPill tone="warning">Verification expired</StatusPill>
            {:else}
              <StatusPill tone="info">{String(row.verification_status)}</StatusPill>
            {/if}
          {:else if key === 'check_interval'}
            <StatusPill tone="info">{String(row.check_interval) === 'weekly' ? 'Weekly' : 'Daily'}</StatusPill>
          {:else if key === 'last_check_at'}
            {String(row.last_check_at) ? new Date(String(row.last_check_at)).toLocaleString() : 'Never'}
          {:else if key === 'next_check_at'}
            {String(row.next_check_at) ? new Date(String(row.next_check_at)).toLocaleString() : 'Not scheduled'}
          {:else if key === 'actions' && canManage}
            <div class="glass-action-buttons">
              {#if String(row.verification_status) === 'pending'}
                <Button variant="secondary" size="sm" onclick={() => handleVerifyDomain(domains.find((d) => d.id === String(row.id))!)}>Verify</Button>
              {/if}
              {#if String(row.verification_status) === 'verified'}
                <Button variant="primary" size="sm" onclick={() => handleScanDomain(domains.find((d) => d.id === String(row.id))!)}>Scan now</Button>
                <Button variant="secondary" size="sm" onclick={() => handleRunCheckNow(domains.find((d) => d.id === String(row.id))!)}>Run check now</Button>
              {/if}
              <Button variant="secondary" size="sm" onclick={() => handleViewDomainChecks(domains.find((d) => d.id === String(row.id))!)}>View checks</Button>
              <Button variant="danger" size="sm" onclick={() => handleDeleteDomain(domains.find((d) => d.id === String(row.id))!)}>Delete</Button>
            </div>
          {/if}
        {/snippet}
      </Table>
    {/if}
  </section>

  <!-- Connectors Section -->
  <section class="settings-section">
    <div class="section-header">
      <h3>Breach data connectors (BYOK)</h3>
      {#if canManage}
        <Button variant="secondary" onclick={() => showNewConnectorModal = true}>Add connector</Button>
      {/if}
    </div>
    {#if canManage}
      <p class="section-help">Add a breach data connector using your own API key. Have I Been Pwned (paid) provides domain breach search. Hudson Rock Cavalier (free) provides infostealer credential lookup. Keys are encrypted at rest.</p>
    {/if}
    <InfoTip text="Bring your own API keys for Have I Been Pwned (paid) and Hudson Rock Cavalier (free). Keys are encrypted at rest." />

    {#if connectorsLoading}
      <p class="glass-muted">Loading connectors...</p>
    {:else if connectorsErr}
      <div class="glass-notice glass-notice--warning" role="alert">{connectorsErr}</div>
    {:else if connectors.length === 0}
      <div class="glass-notice">
        No connectors configured. Add a connector to enable breach monitoring.
      </div>
    {:else}
      <Table
        columns={connectorColumns}
        rows={connectorRows as unknown as Record<string, string | number>[]}
        caption="Breach data connectors for your Company"
      >
        {#snippet cell(row, key)}
          {#if key === 'connector_type'}
            <StatusPill tone="info">{String(row.connector_type).toUpperCase()}</StatusPill>
          {:else if key === 'enabled'}
            <StatusPill tone={row.enabled ? 'good' : 'info'}>{(row.enabled ? 'Yes' : 'No') as string}</StatusPill>
          {:else if key === 'last_used_at'}
            {String(row.last_used_at) ? new Date(String(row.last_used_at)).toLocaleString() : 'Never'}
          {:else if key === 'actions' && canManage}
            <div class="glass-action-buttons">
              <Button variant="secondary" size="sm" onclick={() => handleTestConnector(connectors.find((c) => c.id === String(row.id))!)}>Test</Button>
              <Button variant="danger" size="sm" onclick={() => handleDeleteConnector(connectors.find((c) => c.id === String(row.id))!)}>Delete</Button>
            </div>
          {/if}
        {/snippet}
      </Table>
    {/if}
  </section>

  <!-- Alerts Section -->
  <section class="settings-section">
    <div class="section-header">
      <h3>Exposure alerts</h3>
    </div>

    {#if alertsLoading}
      <p class="glass-muted">Loading alerts...</p>
    {:else if alertsErr}
      <div class="glass-notice glass-notice--warning" role="alert">{alertsErr}</div>
    {:else if alerts.length === 0}
      <div class="glass-notice glass-notice--success" role="status">No exposure alerts.</div>
    {:else}
      <Table
        columns={alertColumns}
        rows={alertRows as unknown as Record<string, string | number>[]}
        caption="Exposure alerts for your Company"
      >
        {#snippet cell(row, key)}
          {#if key === 'severity'}
            <StatusPill tone={String(row.severity) === 'critical' || String(row.severity) === 'high' ? 'critical' : String(row.severity) === 'medium' ? 'warning' : 'info'}>{String(row.severity)}</StatusPill>
          {:else if key === 'acknowledged'}
            <StatusPill tone={row.acknowledged ? 'good' : 'info'}>{(row.acknowledged ? 'Yes' : 'No') as string}</StatusPill>
          {:else if key === 'created_at'}
            {new Date(String(row.created_at)).toLocaleString()}
          {:else if key === 'actions' && canManage && !row.acknowledged}
            <Button variant="secondary" size="sm" onclick={() => handleAcknowledgeAlert(alerts.find((a) => a.id === String(row.id))!)}>Acknowledge</Button>
          {/if}
        {/snippet}
      </Table>
    {/if}
  </section>

  <!-- New Domain Modal -->
  {#if showNewDomainModal}
    <Modal title="Add domain" open={showNewDomainModal} onclose={() => showNewDomainModal = false}>
      <form onsubmit={(e) => { e.preventDefault(); handleCreateDomain(); }}>
        <div class="glass-form-field">
          <Input
            id="new-domain"
            label="Domain"
            type="text"
            placeholder="example.com"
            bind:value={newDomain}
            required
            tip="The domain to monitor (e.g., example.com). Subdomains will be discovered automatically."
          />
        </div>
        <div class="glass-form-field">
          <Input
            id="new-display-name"
            label="Display name (optional)"
            type="text"
            placeholder="Company website"
            bind:value={newDisplayName}
            tip="A friendly name for this domain."
          />
        </div>
        <div class="glass-form-field">
          <Select
            id="new-check-interval"
            label="Check interval"
            bind:value={newCheckInterval}
            options={[
              { value: 'daily', label: 'Daily (every 24 hours)' },
              { value: 'weekly', label: 'Weekly (every 7 days)' },
            ]}
          />
        </div>
        {#if createDomainErr}
          <div class="glass-notice glass-notice--warning" role="alert">{createDomainErr}</div>
        {/if}
        <div class="glass-modal-actions">
          <Button type="button" variant="secondary" onclick={() => showNewDomainModal = false}>Cancel</Button>
          <Button type="submit" loading={creatingDomain} disabled={!newDomain.trim()}>Add domain</Button>
        </div>
      </form>
    </Modal>
  {/if}

  <!-- New Connector Modal -->
  {#if showNewConnectorModal}
    <Modal title="Add breach data connector" open={showNewConnectorModal} onclose={() => showNewConnectorModal = false}>
      <form onsubmit={(e) => { e.preventDefault(); handleCreateConnector(); }}>
        <div class="glass-form-field">
          <Select
            id="connector-type"
            label="Connector type"
            bind:value={newConnectorType}
            options={[
              { value: 'hibp', label: 'Have I Been Pwned (paid, domain search)' },
              { value: 'hudsonrock', label: 'Hudson Rock Cavalier (free, infostealer lookup)' },
            ]}
          />
        </div>
        <div class="glass-form-field">
          <Input
            id="connector-name"
            label="Name"
            type="text"
            placeholder="HIBP Production"
            bind:value={newConnectorName}
            required
          />
        </div>
        <div class="glass-form-field">
          <Input
            id="connector-api-key"
            label="API Key"
            type="password"
            placeholder="Enter API key"
            bind:value={newConnectorApiKey}
            required
            tip="This key will be encrypted at rest. For HIBP, use a domain search key. For Hudson Rock, use a Cavalier API key."
          />
        </div>
        {#if createConnectorErr}
          <div class="glass-notice glass-notice--warning" role="alert">{createConnectorErr}</div>
        {/if}
        <div class="glass-modal-actions">
          <Button type="button" variant="secondary" onclick={() => showNewConnectorModal = false}>Cancel</Button>
          <Button type="submit" loading={creatingConnector} disabled={!newConnectorName.trim() || !newConnectorApiKey.trim()}>Add connector</Button>
        </div>
      </form>
    </Modal>
  {/if}

  <!-- Scan Results Modal -->
  {#if scanningDomain}
    <Modal title={`Scan results for ${scanningDomain.domain}`} open={true} onclose={() => { scanningDomain = null; scanResults = []; scanAlerts = []; }}>
      {#if scanning}
        <p class="glass-muted">Scanning... this may take a minute.</p>
      {:else if scanErr}
        <div class="glass-notice glass-notice--warning" role="alert">{scanErr}</div>
      {:else}
        <div class="scan-summary">
          <h4>Check results</h4>
          <Table
            columns={scanResultColumns}
            rows={scanResultRows as unknown as Record<string, string | number>[]}
            caption="Domain check results"
          >
            {#snippet cell(row, key)}
              {#if key === 'summary'}
                <pre class="json-summary">{String(row.summary)}</pre>
              {:else}
                {String(row[key] ?? '')}
              {/if}
            {/snippet}
          </Table>
          {#if scanAlerts.length > 0}
            <h4>New alerts generated</h4>
            <Table
              columns={scanAlertColumns}
              rows={scanAlertRows as unknown as Record<string, string | number>[]}
              caption="Alerts generated from scan"
            >
              {#snippet cell(row, key)}
                {#if key === 'severity'}
                  <StatusPill tone={String(row.severity) === 'critical' || String(row.severity) === 'high' ? 'critical' : String(row.severity) === 'medium' ? 'warning' : 'info'}>{String(row.severity)}</StatusPill>
                {:else}
                  {String(row[key] ?? '')}
                {/if}
              {/snippet}
            </Table>
          {/if}
        </div>
      {/if}
      <div class="glass-modal-actions">
        <Button variant="secondary" onclick={() => { scanningDomain = null; scanResults = []; scanAlerts = []; }}>Close</Button>
      </div>
    </Modal>
  {/if}

  <!-- Domain Checks Modal -->
  {#if selectedDomain}
    <Modal title={`Check history for ${selectedDomain.domain}`} open={true} onclose={() => { selectedDomain = null; domainChecks = []; }}>
      {#if domainChecksLoading}
        <p class="glass-muted">Loading check history...</p>
      {:else}
        <Table
          columns={domainCheckColumns}
          rows={domainCheckRows as unknown as Record<string, string | number>[]}
          caption="Historical check results for this domain"
        >
          {#snippet cell(row, key)}
            {#if key === 'summary'}
              <pre class="json-summary">{String(row.summary)}</pre>
            {:else if key === 'completed_at'}
              {String(row.completed_at) ? new Date(String(row.completed_at)).toLocaleString() : '—'}
            {:else}
              {String(row[key] ?? '')}
            {/if}
          {/snippet}
        </Table>
      {/if}
      <div class="glass-modal-actions">
        <Button variant="secondary" onclick={() => { selectedDomain = null; domainChecks = []; }}>Close</Button>
      </div>
    </Modal>
  {/if}
</Card>

<style>
  .card-desc {
    color: var(--glass-text-secondary);
    margin-bottom: var(--glass-space-4);
    font-size: var(--glass-type-sm);
  }
  .settings-section {
    margin-bottom: var(--glass-space-6);
  }
  .settings-section:last-child {
    margin-bottom: 0;
  }
  .section-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: var(--glass-space-3);
  }
  .section-header h3 {
    margin: 0;
    font-size: var(--glass-type-md);
    color: var(--glass-text-primary);
  }
  .section-help {
    margin: 0 0 var(--glass-space-3);
    font-size: var(--glass-type-sm);
    color: var(--glass-text-secondary);
    line-height: 1.5;
  }
  .glass-form-field {
    margin-bottom: var(--glass-space-3);
  }
  .glass-muted {
    color: var(--glass-text-muted);
    font-style: italic;
  }
  .glass-notice {
    padding: var(--glass-space-3) var(--glass-space-4);
    border-radius: var(--glass-radius-sm);
    font-size: var(--glass-type-sm);
    line-height: 1.5;
  }
  .glass-notice--success {
    background: var(--glass-status-protected-bg);
    border: 1px solid var(--glass-status-protected-border);
    color: var(--glass-status-protected);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-protected-glow);
  }
  .glass-notice--warning {
    background: var(--glass-status-warning-bg);
    border: 1px solid var(--glass-status-warning-border);
    color: var(--glass-status-warning);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-warning-glow);
  }
  .glass-action-buttons {
    display: flex;
    gap: var(--glass-space-2);
    flex-wrap: wrap;
  }
  .glass-modal-actions {
    display: flex;
    justify-content: flex-end;
    gap: var(--glass-space-3);
    margin-top: var(--glass-space-4);
    padding-top: var(--glass-space-4);
    border-top: 1px solid rgba(255, 255, 255, 0.1);
  }
  .scan-summary h4 {
    margin: var(--glass-space-4) 0 var(--glass-space-2);
    font-size: var(--glass-type-sm);
  }
  .scan-summary h4:first-child {
    margin-top: 0;
  }
  .json-summary {
    margin: 0;
    font-size: var(--glass-type-xs);
    white-space: pre-wrap;
    word-break: break-word;
  }
</style>
