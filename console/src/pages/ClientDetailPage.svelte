<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- label="Company name" label="Contact person" label="Contact email" label="Support email" label="Alert email" -->
<!-- tip="Registered or trading name" tip="Full name of the primary contact person" tip="Email address for the primary contact" tip="Email address for support enquiries" tip="Email address for urgent alerts" tip="Country or 2 letter country code" -->
<script lang="ts">
  import BarChart, { type ChartDatum } from '../lib/BarChart.svelte';
  import ModuleStatusStrip from '../lib/ModuleStatusStrip.svelte';
  import { isLinux } from '../lib/device';
  import { asrRules, getDefaultAsrSettings } from '../lib/asr-rules';
  import ActivityPage from './ActivityPage.svelte';
  import { Button, Badge, Card, EmptyState, InfoTip, Input, Modal, PageHeader, Select, Skeleton, Table, Tabs, Toggle } from '../lib/ui';
  import ClientProfileSettings from '../components/client/ClientProfileSettings.svelte';
  import ClientFeaturesSettings from '../components/client/ClientFeaturesSettings.svelte';
  import ClientRemoteRelaySettings from '../components/client/ClientRemoteRelaySettings.svelte';
  import ClientSitesSettings from '../components/client/ClientSitesSettings.svelte';
  import ClientRecipientsSettings from '../components/client/ClientRecipientsSettings.svelte';
  import ClientEmailSettings from '../components/client/ClientEmailSettings.svelte';
  import ClientUsersSettings from '../components/client/ClientUsersSettings.svelte';
  import ClientSoftwareInventory from '../components/client/ClientSoftwareInventory.svelte';
  import EmailConnectorsSettings from '../components/client/EmailConnectorsSettings.svelte';
  import MonthlyReportSettingsPanel from '../components/client/MonthlyReportSettingsPanel.svelte';
  import ExposureMonitoringSettings from '../components/client/ExposureMonitoringSettings.svelte';
  import PrivacySettingsPage from '../pages/PrivacySettingsPage.svelte';
  import KidsProfilesPage from '../pages/KidsProfilesPage.svelte';
  import help from '../lib/help/client';
  import {
    ruruApi,
    type ApiAlert,
    type ApiClient,
    type ApiDetectionsResponse,
    type ApiDevice,
    type ApiPatchesResponse,
    type ApiPolicy,
    type ApiPolicyTemplate,
    type ApiClientPolicyAssignment,
    type ApiStepUpProof,
    type ApiClientEmailSettings,
    type ApiMonthlyReportSettings,
    type ApiMonthlyReportSnapshot,
    type AuthMeResponse,
    performPasskeyStepUp,
  } from '../lib/api';

  interface Props {
    client: ApiClient;
    devices: ApiDevice[];
    alerts: ApiAlert[];
    currentAdmin?: AuthMeResponse['admin'] | null;
    installMode?: 'single_company' | 'provider';
    onBack: () => void;
    onOpenDevice: (id: string) => void;
    onAddDevices: (clientId: string) => void;
    onClientUpdated: () => Promise<void>;
  }

  let {
    client,
    devices,
    alerts,
    currentAdmin = null,
    installMode = 'single_company',
    onBack,
    onOpenDevice,
    onAddDevices,
    onClientUpdated,
  }: Props = $props();
  const isSingleCompany = $derived(installMode === 'single_company');

  async function handleClientUpdated(): Promise<void> {
    await onClientUpdated();
    await loadMonthlyReportSettings();
  }

  type ClientTab = 'overview' | 'devices' | 'software' | 'threats_patches' | 'health' | 'policies' | 'activity' | 'reports' | 'settings';
  let activeTab = $state<ClientTab>('overview');



  type SettingsTab = 'profile' | 'sites' | 'recipients' | 'email' | 'reports' | 'exposure' | 'email-connectors' | 'privacy' | 'users' | 'web-filtering-profiles' | 'features' | 'remote-relay';
  let activeSettingsTab = $state<SettingsTab>('profile');

  const openAlerts = $derived(alerts.filter((a) => !a.acknowledged));
  const defenderDevices = $derived(devices.filter((d) => !isLinux(d)));
  const defenderProtected = $derived(defenderDevices.filter((d) => d.defender.real_time_protection).length);

  const deviceScoreChart = $derived<ChartDatum[]>(
    devices.filter((d) => d.posture_measured).map((d) => ({
      label: d.hostname.slice(0, 22),
      value: d.posture_score,
      max: 100,
      tone: d.posture_score >= 80 ? 'ok' : d.posture_score >= 60 ? 'warn' : 'danger',
    }))
  );

  // Patches tab state
  let patchesData = $state<ApiPatchesResponse | null>(null);
  let patchesLoading = $state(false);
  let patchesErr = $state('');

  // Detections tab state
  let detectionsData = $state<ApiDetectionsResponse | null>(null);
  let detectionsLoading = $state(false);
  let detectionsErr = $state('');
  let threatsSubTab = $state<'patches' | 'detections'>('patches');

  // Policies tab state
  let policy = $state<ApiPolicy | null>(null);
  let policyLoading = $state(false);
  let policyErr = $state('');

  // Policy assignment state
  let policyTemplates = $state<ApiPolicyTemplate[]>([]);
  let policyAssignment = $state<{ assigned: boolean; assignment?: ApiClientPolicyAssignment }>({ assigned: false });
  let policyAssignLoading = $state(false);
  let policyAssignError = $state('');
  let selectedTemplateId = $state<string>('');
  let showCreateTemplate = $state(false);
  let createTemplateSaving = $state(false);
  let createTemplateError = $state('');
  let createTemplateStepUp = $state<ApiStepUpProof | null>(null);
  let createTemplateAwaitingPasskey = $state(false);

  interface CreateTemplateSettings {
    name: string;
    description: string;
    defender: {
      managed: boolean;
      real_time_protection: boolean;
      behavior_monitoring: boolean;
      pua_blocking: 'true' | 'false';
      network_protection: boolean;
      cloud_block_level: 'default' | 'high' | 'high_plus' | 'zero_tolerance';
      cloud_protection: boolean;
      automatic_sample_submission: boolean;
      smart_screen_enabled: boolean;
      prevent_smart_screen_prompt_override: boolean;
      enable_smart_screen_in_shell: boolean;
      exclusions: string[];
      scheduled_scan: { type: 'quick' | 'full'; frequency: 'daily' | 'weekly'; time: string };
      signature_update_interval_hours: string;
      controlled_folder_access: 'off' | 'audit' | 'block';
    };
    firewall: {
      managed: boolean;
      domain_enabled: boolean;
      private_enabled: boolean;
      public_enabled: boolean;
    };
    asr: Record<string, 'off' | 'audit' | 'block'>;
    exclusions: {
      paths: { value: string; reason: string; expires: string }[];
      extensions: { value: string; reason: string; expires: string }[];
      processes: { value: string; reason: string; expires: string }[];
    };
    agent: {
      tray_visible: boolean;
      scan_permissions: 'admin_only' | 'all_users';
      update_channel: 'stable' | 'canary';
    };
    vault: {
      managed: boolean;
      deploy_extension: boolean;
      chrome_extension_id: string;
      edge_extension_id: string;
    };
  }

  let createTemplateSettings = $state<CreateTemplateSettings>({
    name: 'Custom Template',
    description: '',
    defender: {
      managed: true,
      real_time_protection: true,
      behavior_monitoring: true,
      pua_blocking: 'true',
      network_protection: true,
      cloud_block_level: 'default',
      cloud_protection: true,
      automatic_sample_submission: true,
      smart_screen_enabled: true,
      prevent_smart_screen_prompt_override: true,
      enable_smart_screen_in_shell: true,
      exclusions: [],
      scheduled_scan: { type: 'quick', frequency: 'daily', time: '02:00' },
      signature_update_interval_hours: '4',
      controlled_folder_access: 'audit',
    },
    firewall: {
      managed: true,
      domain_enabled: true,
      private_enabled: true,
      public_enabled: true,
    },
    asr: {},
    exclusions: { paths: [], extensions: [], processes: [] },
    agent: { tray_visible: true, scan_permissions: 'admin_only', update_channel: 'stable' },
    vault: { managed: false, deploy_extension: false, chrome_extension_id: '', edge_extension_id: '' },
  });

  const templateTabs = [
    { id: 'defender', label: 'Threat prevention' },
    { id: 'firewall', label: 'Firewall' },
    { id: 'asr', label: 'Attack surface reduction' },
    { id: 'exclusions', label: 'Exclusions' },
    { id: 'agent', label: 'Agent' },
    { id: 'vault', label: 'Vault extension' },
    { id: 'app-control', label: 'Application control' },
  ];

  let editorTabs = $state<'defender' | 'firewall' | 'asr' | 'exclusions' | 'agent' | 'vault' | 'app-control'>('defender');

  function getTemplateName(templateId: string): string {
    const template = policyTemplates.find((t) => t.id === templateId);
    return template ? template.name : templateId;
  }

  // Client email settings
  let clientEmailSettings = $state<ApiClientEmailSettings | null>(null);

  // Reports tab state
  let monthlyReportSettings = $state<ApiMonthlyReportSettings | null>(null);
  let monthlyReportSnapshots = $state<ApiMonthlyReportSnapshot[]>([]);
  let snapshotsLoading = $state(false);
  let snapshotsErr = $state('');
  let snapshotsLoaded = $state(false);

  // Exposure monitoring summary
  let exposureSummary = $state<{ domains_count: number; verified_domains: number; total_alerts: number; connectors_count: number } | null>(null);
  let exposureSummaryLoading = $state(false);

  function selectTab(tab: ClientTab): void {
    activeTab = tab;
    activeSettingsTab = 'profile';
    if (tab === 'threats_patches' && !patchesData && !patchesLoading) {
      void loadPatches();
    } else if (tab === 'threats_patches' && !detectionsData && !detectionsLoading) {
      void loadDetections();
    } else if (tab === 'health' && !policyLoading) {
      void loadPolicy();
    } else if (tab === 'policies' && !policyAssignLoading && policyTemplates.length === 0) {
      void loadPolicyTemplatesAndAssignment();
    } else if (tab === 'reports') {
      void loadMonthlyReportSettings();
      // Do not auto-load snapshots; wait for user to click Generate/Load
    } else if (tab === 'settings') {
      void loadEmailSettings();
    }
  }

  function selectSettingsTab(tab: SettingsTab): void {
    activeSettingsTab = tab;
    if (tab === 'reports') {
      void loadMonthlyReportSettings();
    }
  }

  $effect(() => {
    if (activeTab === 'settings' && (activeSettingsTab === 'privacy' || activeSettingsTab === 'web-filtering-profiles')) {
      function handleEscape(e: KeyboardEvent) {
        if (e.key === 'Escape') {
          activeSettingsTab = 'profile';
        }
      }
      window.addEventListener('keydown', handleEscape);
      return () => window.removeEventListener('keydown', handleEscape);
    }
  });

  async function loadPatches(): Promise<void> {
    patchesLoading = true;
    patchesErr = '';
    try {
      patchesData = await ruruApi.getClientPatches(client.id);
    } catch (err) {
      patchesErr = err instanceof Error ? err.message : 'Failed to load client patches.';
    } finally {
      patchesLoading = false;
    }
  }

  async function loadDetections(): Promise<void> {
    detectionsLoading = true;
    detectionsErr = '';
    try {
      detectionsData = await ruruApi.getClientDetections(client.id);
    } catch (err) {
      detectionsErr = err instanceof Error ? err.message : 'Failed to load client detections.';
    } finally {
      detectionsLoading = false;
    }
  }

  async function loadPolicy(): Promise<void> {
    policyLoading = true;
    policyErr = '';
    try {
      policy = await ruruApi.getPolicy(client.id);
    } catch (err) {
      policyErr = err instanceof Error ? err.message : 'Failed to load policy.';
      policy = null;
    } finally {
      policyLoading = false;
    }
  }

  async function loadPolicyTemplatesAndAssignment(): Promise<void> {
    policyAssignLoading = true;
    policyAssignError = '';
    try {
      const [templatesRes, assignmentRes] = await Promise.all([
        ruruApi.listPolicyTemplates(),
        ruruApi.getClientPolicyAssignment(client.id),
      ]);
      policyTemplates = templatesRes.templates ?? [];
      policyAssignment = assignmentRes;
      if (assignmentRes.assigned && assignmentRes.assignment) {
        selectedTemplateId = assignmentRes.assignment.template_id;
      }
    } catch (err) {
      policyAssignError = err instanceof Error ? err.message : 'Failed to load policy templates.';
      policyTemplates = [];
      policyAssignment = { assigned: false };
    } finally {
      policyAssignLoading = false;
    }
  }

  async function assignPolicyTemplate(templateId: string): Promise<void> {
    const template = policyTemplates.find((t) => t.id === templateId);
    if (!template) return;

    policyAssignLoading = true;
    policyAssignError = '';
    try {
      const activeDeviceIds = devices.filter((d) => d.status === 'active').map((d) => d.id);
      await ruruApi.setClientPolicyAssignment(client.id, { template_id: templateId, template_version: template.version }, activeDeviceIds);
      policyAssignment = { assigned: true, assignment: { client_id: client.id, tenant_id: template.tenant_id, template_id: templateId, template_version: template.version, assigned_by: 'current user', assigned_at: new Date().toISOString() } };
      selectedTemplateId = templateId;
    } catch (err) {
      policyAssignError = err instanceof Error ? err.message : 'Failed to assign policy template.';
    } finally {
      policyAssignLoading = false;
    }
  }

  function openCreateTemplate(): void {
    showCreateTemplate = true;
    createTemplateSettings = {
      name: 'Custom Template',
      description: '',
      defender: getDefaultDefenderSettings(),
      firewall: getDefaultFirewallSettings(),
      asr: getDefaultAsrSettings('recommended'),
      exclusions: { paths: [], extensions: [], processes: [] },
      agent: getDefaultAgentSettings(),
      vault: getDefaultVaultSettings(),
    };
    createTemplateError = '';
    createTemplateStepUp = null;
    createTemplateAwaitingPasskey = false;
    createTemplateSaving = false;
  }

  function closeCreateTemplate(): void {
    if (createTemplateSaving) return;
    showCreateTemplate = false;
  }

  function getDefaultDefenderSettings(): CreateTemplateSettings['defender'] {
    return {
      managed: true,
      real_time_protection: true,
      behavior_monitoring: true,
      pua_blocking: 'true',
      network_protection: true,
      cloud_block_level: 'default',
      cloud_protection: true,
      automatic_sample_submission: true,
      smart_screen_enabled: true,
      prevent_smart_screen_prompt_override: true,
      enable_smart_screen_in_shell: true,
      exclusions: [],
      scheduled_scan: { type: 'quick', frequency: 'daily', time: '02:00' },
      signature_update_interval_hours: '4',
      controlled_folder_access: 'audit',
    };
  }

  function getDefaultFirewallSettings(): CreateTemplateSettings['firewall'] {
    return {
      managed: true,
      domain_enabled: true,
      private_enabled: true,
      public_enabled: true,
    };
  }

  

  function getDefaultAgentSettings(): CreateTemplateSettings['agent'] {
    return {
      tray_visible: true,
      scan_permissions: 'admin_only',
      update_channel: 'stable',
    };
  }

  function getDefaultVaultSettings(): CreateTemplateSettings['vault'] {
    return {
      managed: false,
      deploy_extension: false,
      chrome_extension_id: '',
      edge_extension_id: '',
    };
  }

  async function prepareCreateTemplatePasskey(): Promise<void> {
    createTemplateAwaitingPasskey = true;
    createTemplateError = '';
    try {
      const payload = {
        name: 'Custom Template',
        description: 'Created from Client Policies tab',
        settings: createTemplateSettings,
      };
      createTemplateStepUp = await performPasskeyStepUp('policy_template.create', { payload, change_summary: 'Created new custom template from Client Policies tab' });
    } catch (err) {
      createTemplateAwaitingPasskey = false;
      createTemplateError = err instanceof Error ? err.message : 'Passkey step up failed.';
    }
  }

  async function saveCreateTemplate(): Promise<void> {
    if (!createTemplateStepUp) {
      await prepareCreateTemplatePasskey();
      if (!createTemplateStepUp) return;
    }
    createTemplateSaving = true;
    createTemplateError = '';
    try {
      await ruruApi.createPolicyTemplate(
        { name: 'Custom Template', description: 'Created from Client Policies tab', settings: createTemplateSettings as unknown as Record<string, unknown> },
        createTemplateStepUp!
      );
      closeCreateTemplate();
      await loadPolicyTemplatesAndAssignment();
    } catch (err) {
      createTemplateError = err instanceof Error ? err.message : 'Could not create template.';
    } finally {
      createTemplateSaving = false;
      createTemplateAwaitingPasskey = false;
      createTemplateStepUp = null;
    }
  }

  async function loadEmailSettings(): Promise<void> {
    try {
      clientEmailSettings = await ruruApi.getClientEmailSettings(client.id);
    } catch {
      clientEmailSettings = null;
    }
  }

  async function loadMonthlyReportSettings(): Promise<void> {
    try {
      monthlyReportSettings = await ruruApi.getMonthlyReportSettings(client.id);
    } catch {
      monthlyReportSettings = null;
    }
  }

  async function loadSnapshots(): Promise<void> {
    snapshotsLoading = true;
    snapshotsErr = '';
    try {
      const res = await ruruApi.listMonthlyReportSnapshots(client.id);
      monthlyReportSnapshots = res.snapshots ?? [];
      snapshotsLoaded = true;
    } catch (err) {
      snapshotsErr = err instanceof Error ? err.message : 'Failed to load monthly report snapshots.';
    } finally {
      snapshotsLoading = false;
    }
  }

  async function loadExposureSummary(): Promise<void> {
    if (exposureSummaryLoading || exposureSummary) return;
    exposureSummaryLoading = true;
    try {
      const [domainsRes, connectorsRes, alertsRes] = await Promise.all([
        ruruApi.listClientDomains(client.id),
        ruruApi.listExposureConnectors(client.id),
        ruruApi.listExposureAlerts(client.id, false, 100),
      ]);
      const domains = domainsRes.domains ?? [];
      const connectors = connectorsRes.connectors ?? [];
      const alerts = alertsRes.alerts ?? [];
      exposureSummary = {
        domains_count: domains.length,
        verified_domains: domains.filter((d) => d.verification_status === 'verified').length,
        total_alerts: alerts.filter((a) => !a.acknowledged).length,
        connectors_count: connectors.length,
      };
    } catch {
      // Ignore errors, summary is optional
    } finally {
      exposureSummaryLoading = false;
    }
  }

  // Initial load
  $effect(() => {
    if (activeTab === 'overview') {
      void loadExposureSummary();
      if (!policy && !policyLoading) void loadPolicy();
    } else if (activeTab === 'threats_patches') {
      if (!patchesData && !patchesLoading) void loadPatches();
      if (!detectionsData && !detectionsLoading) void loadDetections();
    } else if (activeTab === 'health') {
      if (!policy && !policyLoading) void loadPolicy();
    } else if (activeTab === 'policies') {
      if (policyTemplates.length === 0 && !policyAssignLoading) void loadPolicyTemplatesAndAssignment();
    } else if (activeTab === 'reports') {
      // Do not auto-load; user clicks Load/Generate
    } else if (activeTab === 'settings') {
      void loadEmailSettings();
    }
  });
</script>

<!-- Breadcrumbs -->
<nav class="glass-breadcrumbs" aria-label="Breadcrumb">
  <ol>
    <li><a href="#/clients" onclick={onBack}>{isSingleCompany ? 'Sites' : 'Clients'}</a></li>
    <li class="separator" aria-hidden="true">/</li>
    <li><span aria-current="page">{client.name}</span></li>
    <li class="separator" aria-hidden="true">/</li>
    <li>
      <span aria-current="page">
        {activeTab === 'overview' ? 'Overview' :
         activeTab === 'devices' ? 'Devices' :
         activeTab === 'software' ? 'Software' :
         activeTab === 'threats_patches' ? 'Threats and patches' :
         activeTab === 'health' ? 'Health' :
         activeTab === 'policies' ? 'Policies' :
         activeTab === 'activity' ? 'Activity' :
         activeTab === 'reports' ? 'Reports' :
         isSingleCompany ? 'Site settings' : 'Client settings'}
      </span>
    </li>
  </ol>
</nav>

<PageHeader title={client.name} detail={`${client.country || 'NZ'} · ${client.device_count} devices · ${client.measured_device_count > 0 ? `Security score ${client.posture_score}/100` : 'Not measured yet'}`} {help}>
  {#snippet actions()}
    <div class="glass-action-row">
      <Button variant="secondary" onclick={onBack}>{isSingleCompany ? 'Back to Sites' : 'Back to Clients'}</Button>
      <Button onclick={() => onAddDevices(client.id)}>Add devices</Button>
    </div>
  {/snippet}
</PageHeader>

<div class="tabs-container">
  <Tabs
    tabs={[
      { id: 'overview', label: 'Overview' },
      { id: 'devices', label: `Devices (${devices.length})` },
      { id: 'software', label: 'Software' },
      { id: 'threats_patches', label: 'Threats and patches' },
      { id: 'health', label: 'Health' },
      { id: 'policies', label: 'Policies' },
      { id: 'activity', label: 'Activity' },
      { id: 'reports', label: 'Reports' },
      { id: 'settings', label: isSingleCompany ? 'Site settings' : 'Client settings' },
    ]}
    active={activeTab}
    onchange={(id) => selectTab(id as ClientTab)}
  />

  {#if activeTab === 'settings'}
    <div class="settings-submenu">
      <Tabs
        tabs={[
          { id: 'profile', label: 'Profile' },
          { id: 'sites', label: 'Sites' },
          { id: 'recipients', label: 'Alerts and reports' },
          { id: 'email', label: 'Email' },
          { id: 'reports', label: 'Reports' },
          { id: 'exposure', label: 'Exposure monitoring' },
          { id: 'email-connectors', label: 'Email connectors' },
          ...(!isSingleCompany ? [{ id: 'privacy', label: 'Privacy' }] : []),
          { id: 'users', label: 'Users and sign in' },
          ...(!isSingleCompany ? [{ id: 'web-filtering-profiles', label: 'Web filtering profiles' }] : []),
          { id: 'features', label: 'Features' },
          { id: 'remote-relay', label: 'Remote desktop relay' },
        ]}
        active={activeSettingsTab}
        onchange={(id) => selectSettingsTab(id as SettingsTab)}
      />
    </div>
  {/if}
  </div>

{#if activeTab === 'overview'}
  <section class="client-stats">
    <Card>
      <div class="metric-value">{client.online_count} / {client.device_count}</div>
      <div class="metric-label">Devices online</div>
    </Card>
    <Card>
      <div class="metric-value">{client.measured_device_count > 0 ? `${client.posture_score}/100` : 'Not measured yet'}</div>
      <div class="metric-label">Company security score</div>
    </Card>
    <Card>
      <div class="metric-value">{defenderProtected} / {defenderDevices.length}</div>
      <div class="metric-label">Defender protected</div>
    </Card>
    <Card>
      <div class="metric-value">{openAlerts.length}</div>
      <div class="metric-label">Open alerts</div>
    </Card>
  </section>

  <BarChart title={`Device posture scores in ${client.name}`} unit="/100" items={deviceScoreChart} />

  <!-- Setup checklist card -->
  <Card heading="Setup checklist">
    <p class="card-desc">Complete these steps to get the most out of Ruru for your Company.</p>
    <div class="checklist">
      <div class="checklist-item">
        <span class="check-icon {client.device_count > 0 ? 'done' : 'pending'}">{client.device_count > 0 ? '✓' : '○'}</span>
        <div>
          <strong>Install the agent</strong>
          <span class="check-desc">At least one device enrolled and reporting.</span>
        </div>
      </div>
      <div class="checklist-item">
        <span class="check-icon {client.contact_email ? 'done' : 'pending'}">{client.contact_email ? '✓' : '○'}</span>
        <div>
          <strong>Add alert recipients</strong>
          <span class="check-desc">At least one recipient configured for alerts and reports.</span>
        </div>
      </div>
      <div class="checklist-item">
        <span class="check-icon {clientEmailSettings?.display_name ? 'done' : 'pending'}">{clientEmailSettings?.display_name ? '✓' : '○'}</span>
        <div>
          <strong>Set email identity</strong>
          <span class="check-desc">Display name and Reply-To configured for your Company.</span>
        </div>
      </div>
      <div class="checklist-item">
        <span class="check-icon pending">○</span>
        <div>
          <strong>Add sites</strong>
          <span class="check-desc">Optional. Organise devices by location.</span>
        </div>
      </div>
      {#if !policy}
        <div class="checklist-item">
          <span class="check-icon pending">○</span>
          <div>
            <strong>Assign a policy</strong>
            <span class="check-desc">Policy profile with module defaults and schedules.</span>
          </div>
        </div>
      {/if}
    </div>
  </Card>

  <!-- Exposure monitoring summary -->
  <Card heading="External exposure monitoring">
    <p class="card-desc">Summary of domain monitoring for certificate transparency, DNS/email security, TLS, and breach data.</p>
    <div class="exposure-summary">
      <div class="exposure-metric">
        <span class="exposure-value">{exposureSummary?.domains_count ?? 0}</span>
        <span class="exposure-label">Domains monitored</span>
      </div>
      <div class="exposure-metric">
        <span class="exposure-value">{exposureSummary?.verified_domains ?? 0}</span>
        <span class="exposure-label">Verified</span>
      </div>
      <div class="exposure-metric">
        <span class="exposure-value">{exposureSummary?.total_alerts ?? 0}</span>
        <span class="exposure-label">Active alerts</span>
      </div>
      <div class="exposure-metric">
        <span class="exposure-value">{exposureSummary?.connectors_count ?? 0}</span>
        <span class="exposure-label">Breach connectors</span>
      </div>
    </div>
    <div class="exposure-action">
      <Button variant="secondary" onclick={() => { activeTab = 'settings'; activeSettingsTab = 'exposure'; }}>
        Configure monitoring
      </Button>
    </div>
  </Card>

{:else if activeTab === 'devices'}
  <section class="card">
    <h3>Devices ({devices.length})</h3>
    {#if devices.length === 0}
      <EmptyState title="No devices enrolled yet" detail="Click Add devices to generate an installer command for your Company.">
        {#snippet action()}
          <Button onclick={() => onAddDevices(client.id)}>Add devices</Button>
        {/snippet}
      </EmptyState>
    {:else}
      <div class="glass-table-wrap">
        <table class="glass-table">
          <caption class="glass-visually-hidden">Devices enrolled in your Company with status, posture score, and modules</caption>
          <thead>
            <tr>
              <th scope="col">Device</th>
              <th scope="col">Status</th>
              <th scope="col">Score</th>
              <th scope="col">Modules</th>
            </tr>
          </thead>
          <tbody>
            {#each devices as dev (dev.id)}
              <tr>
                <td>
                  <Button variant="ghost" size="sm" onclick={() => onOpenDevice(dev.id)}>
                    {dev.hostname}
                  </Button>
                  <div class="meta-line">{dev.os_name || 'Endpoint'} {dev.os_version}</div>
                </td>
                <td>
                  {#if dev.online}
                    <Badge tone="protected">Online</Badge>
                  {:else}
                    <Badge>{dev.status}</Badge>
                  {/if}
                </td>
                <td>{dev.posture_measured ? `${dev.posture_score}/100` : 'Not measured yet (Linux checks coming soon)'}</td>
                <td><ModuleStatusStrip modules={dev.modules} device={dev} /></td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </section>
{:else if activeTab === 'software'}
  <ClientSoftwareInventory clientId={client.id} {devices} onOpenDevice={onOpenDevice} />
{:else if activeTab === 'threats_patches'}
  <div class="threats-patches-tabs">
    <Tabs
      tabs={[
        { id: 'patches', label: 'Patches' },
        { id: 'detections', label: 'Detections' },
      ]}
      active={threatsSubTab}
      onchange={(id) => {
        threatsSubTab = id === 'detections' ? 'detections' : 'patches';
        if (id === 'patches' && !patchesData && !patchesLoading) void loadPatches();
        if (id === 'detections' && !detectionsData && !detectionsLoading) void loadDetections();
      }}
    />

    {#if threatsSubTab === 'patches'}
      <section class="card">
        <div class="alert-header">
          <h3>Pending patches in {client.name}</h3>
          <Button variant="secondary" onclick={() => void loadPatches()} loading={patchesLoading}>
            Refresh
          </Button>
        </div>
        {#if patchesLoading}
          <Skeleton lines={5} label="Loading patch status" />
        {:else if patchesErr}
          <div class="glass-notice glass-notice--warning" role="alert">{patchesErr} <Button variant="secondary" onclick={() => void loadPatches()}>Try again</Button></div>
        {:else if !patchesData || patchesData.items.length === 0}
          <div class="glass-notice glass-notice--success" role="status">All reported devices in {client.name} are up to date.</div>
        {:else}
          <Table
            columns={[
              { key: 'device', label: 'Device' },
              { key: 'kb', label: 'KB' },
              { key: 'title', label: 'Title' },
              { key: 'severity', label: 'Severity' },
              { key: 'age', label: 'Age' },
            ]}
            rows={patchesData.items.map((item) => ({
              id: `${item.device_id}-${item.kb}`,
              device_id: item.device_id,
              hostname: item.hostname,
              kb: item.kb,
              title: item.title,
              severity: item.severity,
              age_days: item.age_days,
            }))}
            caption="Pending patches in your Company"
          >
            {#snippet cell(row, key)}
              {#if key === 'device'}
                <Button variant="ghost" size="sm" onclick={() => onOpenDevice(String(row.device_id))}>
                  {String(row.hostname)}
                </Button>
              {:else if key === 'kb'}
                <code>{String(row.kb || 'N/A')}</code>
              {:else if key === 'title'}
                {String(row.title)}
              {:else if key === 'severity'}
                <Badge tone={String(row.severity) === 'Critical' ? 'danger' : 'warning'}>{String(row.severity)}</Badge>
              {:else if key === 'age'}
                {String(row.age_days)}d
              {/if}
            {/snippet}
          </Table>
        {/if}
      </section>
    {:else if threatsSubTab === 'detections'}
      <section class="card">
        <div class="alert-header">
          <h3>Threat detections in {client.name}</h3>
          <Button variant="secondary" onclick={() => void loadDetections()} loading={detectionsLoading}>
            Refresh
          </Button>
        </div>
        {#if detectionsLoading}
          <Skeleton lines={5} label="Loading detections" />
        {:else if detectionsErr}
          <div class="glass-notice glass-notice--warning" role="alert">{detectionsErr} <Button variant="secondary" onclick={() => void loadDetections()}>Try again</Button></div>
        {:else if !detectionsData || detectionsData.items.length === 0}
          <div class="glass-notice glass-notice--success" role="status">No threats detected across devices in {client.name}.</div>
        {:else}
          <Table
            columns={[
              { key: 'device', label: 'Device' },
              { key: 'threat', label: 'Threat' },
              { key: 'severity', label: 'Severity' },
              { key: 'action_taken', label: 'Action taken' },
              { key: 'path', label: 'Path' },
              { key: 'detected', label: 'Detected', nowrap: true },
            ]}
            rows={detectionsData.items.map((det) => ({
              id: `${det.device_id}-${det.detected_at}`,
              device_id: det.device_id,
              hostname: det.hostname,
              threat_name: det.threat_name,
              severity: det.severity,
              action_taken: det.action_taken,
              resource_path: det.resource_path,
              detected_at: det.detected_at,
            }))}
            caption="Threat detections in your Company"
          >
            {#snippet cell(row, key)}
              {#if key === 'device'}
                <Button variant="ghost" size="sm" onclick={() => onOpenDevice(String(row.device_id))}>
                  {String(row.hostname)}
                </Button>
              {:else if key === 'threat'}
                <strong>{String(row.threat_name)}</strong>
              {:else if key === 'severity'}
                <Badge tone={String(row.severity) ? 'danger' : 'info'}>{String(row.severity || 'Not reported')}</Badge>
              {:else if key === 'action_taken'}
                <Badge tone={row.action_taken ? 'protected' : 'info'}>{String(row.action_taken || 'Not reported')}</Badge>
              {:else if key === 'path'}
                <code>{String(row.resource_path || 'Not reported')}</code>
              {:else if key === 'detected'}
                {String(row.detected_at)}
              {/if}
            {/snippet}
          </Table>
        {/if}
      </section>
    {/if}
  </div>
{:else if activeTab === 'health'}
  <section class="card">
    <h3>Health for {client.name}</h3>
    {#if policyLoading}
      <Skeleton lines={3} label="Loading health policy" />
    {:else if policyErr}
      <div class="glass-notice glass-notice--warning" role="alert">{policyErr} <Button variant="secondary" onclick={() => void loadPolicy()}>Try again</Button></div>
    {:else if policy}
      <div class="glass-notice glass-notice--success" role="status">
        Policy <strong>{policy.name}</strong> ({policy.template}) is assigned to your Company.
        <Button variant="secondary" onclick={() => { activeTab = 'policies'; }}>Manage policy</Button>
      </div>
    {:else}
      <div class="glass-notice">
        No policy assigned yet. Go to <strong>Policies</strong> tab to create one.
      </div>
    {/if}
  </section>
{:else if activeTab === 'policies'}
  <section class="card">
    <h3>Policies for {client.name}</h3>
    {#if policyAssignLoading}
      <Skeleton lines={5} label="Loading policy templates" />
    {:else if policyAssignError}
      <div class="glass-notice glass-notice--warning" role="alert">
        {policyAssignError}
        <div class="glass-action-row">
          <Button variant="secondary" onclick={loadPolicyTemplatesAndAssignment} loading={policyAssignLoading} disabled={policyAssignLoading}>Retry</Button>
        </div>
      </div>
    {:else if policyAssignment.assigned && policyAssignment.assignment}
      <Card heading="Assigned policy">
        <p><strong>Template:</strong> {getTemplateName(policyAssignment.assignment.template_id)}</p>
        <p><strong>Version:</strong> v{policyAssignment.assignment.template_version}</p>
        <p><strong>Assigned by:</strong> {policyAssignment.assignment.assigned_by}</p>
        <p><strong>Assigned at:</strong> {new Date(policyAssignment.assignment.assigned_at).toLocaleString()}</p>
      </Card>
      <div class="policy-actions">
        <label class="setting-label" for="policy-template-select">Change policy template</label>
        <Select
          id="policy-template-select"
          label="Select policy template"
          bind:value={selectedTemplateId}
          options={policyTemplates.map((t) => ({ value: t.id, label: `${t.name} (${t.is_builtin ? 'Built-in' : 'Custom'}) v${t.version}` }))}
          disabled={policyAssignLoading}
        />
        <Button onclick={() => assignPolicyTemplate(selectedTemplateId)} loading={policyAssignLoading} disabled={policyAssignLoading || !selectedTemplateId || selectedTemplateId === policyAssignment.assignment?.template_id}>
          {policyAssignLoading ? 'Assigning...' : 'Assign selected template'}
        </Button>
        {#if policyAssignError}
          <div class="glass-notice glass-notice--warning" role="alert">{policyAssignError}</div>
        {/if}
      </div>
    {:else}
      <div class="glass-notice">
        <strong>No policy assigned to your Company.</strong> Devices will use the default Recommended template until you assign one.
      </div>
      <div class="policy-actions">
        <label class="setting-label" for="policy-template-select">Assign a policy template</label>
        <Select
          id="policy-template-select"
          label="Select policy template"
          bind:value={selectedTemplateId}
          options={policyTemplates.map((t) => ({ value: t.id, label: `${t.name} (${t.is_builtin ? 'Built-in' : 'Custom'}) v${t.version}` }))}
          disabled={policyAssignLoading}
        />
        <Button onclick={() => assignPolicyTemplate(selectedTemplateId)} loading={policyAssignLoading} disabled={policyAssignLoading || !selectedTemplateId}>
          {policyAssignLoading ? 'Assigning...' : 'Assign template'}
        </Button>
        <Button variant="secondary" onclick={openCreateTemplate} disabled={policyAssignLoading}>Create policy and assign</Button>
        {#if policyAssignError}
          <div class="glass-notice glass-notice--warning" role="alert">{policyAssignError}</div>
        {/if}
      </div>
    {/if}
  </section>

  {#if showCreateTemplate}
    <Modal open={showCreateTemplate} title="Create new policy template" onclose={closeCreateTemplate}>
      <p class="glass-card__subheading">Configure the template settings, then assign it to your Company.</p>
      <div class="editor-tabs">
        <Tabs tabs={templateTabs} active={editorTabs} onchange={(id) => editorTabs = id as typeof editorTabs} />
      </div>
      {#if editorTabs === 'defender'}
        <div class="editor-section">
          <h4>Microsoft Defender</h4>
          <div class="settings-grid">
            <div class="setting-row">
              <label class="setting-label">Real time protection <InfoTip text="Continuously monitors files and processes. Always enforced on." /></label>
              <Toggle id="rtp" label="" bind:checked={createTemplateSettings.defender.real_time_protection} disabled={true} />
            </div>
            <div class="setting-row">
              <label class="setting-label">Behavior monitoring <InfoTip text="Detects suspicious behavior patterns." /></label>
              <Toggle id="bm" label="" bind:checked={createTemplateSettings.defender.behavior_monitoring} />
            </div>
            <div class="setting-row">
              <label class="setting-label">Cloud delivered protection <InfoTip text="Uses Microsoft cloud for faster threat blocking." /></label>
              <Toggle id="cp" label="" bind:checked={createTemplateSettings.defender.cloud_protection} />
            </div>
            <div class="setting-row">
              <label class="setting-label">Automatic sample submission <InfoTip text="Sends safe samples to Microsoft." /></label>
              <Toggle id="ass" label="" bind:checked={createTemplateSettings.defender.automatic_sample_submission} />
            </div>
            <div class="setting-row">
              <label class="setting-label">PUA blocking <InfoTip text="Blocks potentially unwanted applications." /></label>
              <Select id="pua" label="PUA blocking" bind:value={createTemplateSettings.defender.pua_blocking} options={[{value: 'true', label: 'Block'}, {value: 'false', label: 'Off'}]} />
            </div>
            <div class="setting-row">
              <label class="setting-label">Network Protection <InfoTip text="Blocks malicious IPs/domains across all browsers and apps." /></label>
              <Toggle id="np" label="" bind:checked={createTemplateSettings.defender.network_protection} />
            </div>
            <div class="setting-row">
              <label class="setting-label">SmartScreen for Edge <InfoTip text="Blocks malicious sites/downloads in Edge." /></label>
              <Toggle id="sse" label="" bind:checked={createTemplateSettings.defender.smart_screen_enabled} />
            </div>
            <div class="setting-row">
              <label class="setting-label">Prevent SmartScreen prompt override <InfoTip text="Stops users bypassing SmartScreen for files." /></label>
              <Toggle id="pspo" label="" bind:checked={createTemplateSettings.defender.prevent_smart_screen_prompt_override} />
            </div>
            <div class="setting-row">
              <label class="setting-label">SmartScreen for apps/files (shell) <InfoTip text="Checks files launched from Windows shell." /></label>
              <Toggle id="ssis" label="" bind:checked={createTemplateSettings.defender.enable_smart_screen_in_shell} />
            </div>
            <div class="setting-row">
              <label class="setting-label">Cloud block level <InfoTip text="Default: standard. High: more aggressive. High plus: even more. Zero tolerance: blocks unknown." /></label>
              <Select id="cbl" label="Cloud block level" bind:value={createTemplateSettings.defender.cloud_block_level} options={[{value: 'default', label: 'Default'}, {value: 'high', label: 'High'}, {value: 'high_plus', label: 'High plus'}, {value: 'zero_tolerance', label: 'Zero tolerance'}]} />
            </div>
            <div class="setting-row">
              <label class="setting-label">Scheduled scan <InfoTip text="Quick daily or full weekly at set time." /></label>
              <div class="scan-schedule">
                <Select id="scan-type" label="Scan type" bind:value={createTemplateSettings.defender.scheduled_scan.type} options={[{value: 'quick', label: 'Quick'}, {value: 'full', label: 'Full'}]} />
                <Select id="scan-freq" label="Frequency" bind:value={createTemplateSettings.defender.scheduled_scan.frequency} options={[{value: 'daily', label: 'Daily'}, {value: 'weekly', label: 'Weekly'}]} />
                <Input id="scan-time" label="Time" type="time" bind:value={createTemplateSettings.defender.scheduled_scan.time} placeholder="HH:MM" />
              </div>
            </div>
            <div class="setting-row">
              <label class="setting-label">Signature update interval (hours) <InfoTip text="How often to check for new signatures." /></label>
              <Input id="sig-interval" label="Interval (hours)" type="number" bind:value={createTemplateSettings.defender.signature_update_interval_hours} placeholder="4" min="1" max="168" />
            </div>
            <div class="setting-row">
              <label class="setting-label">Controlled folder access <InfoTip text="Audit logs violations. Block prevents changes. Block requires 7 days audit first." /></label>
              <Select id="cfa" label="Controlled folder access" bind:value={createTemplateSettings.defender.controlled_folder_access} options={[{value: 'off', label: 'Off'}, {value: 'audit', label: 'Audit'}, {value: 'block', label: 'Block'}]} />
            </div>
          </div>
        </div>
      {:else if editorTabs === 'firewall'}
        <div class="editor-section">
          <h4>Windows Firewall</h4>
          <div class="settings-grid">
            <div class="setting-row">
              <label class="setting-label">Domain profile <InfoTip text="Firewall on domain networks." /></label>
              <Toggle id="fw-domain" label="" bind:checked={createTemplateSettings.firewall.domain_enabled} />
            </div>
            <div class="setting-row">
              <label class="setting-label">Private profile <InfoTip text="Firewall on private (home/work) networks." /></label>
              <Toggle id="fw-private" label="" bind:checked={createTemplateSettings.firewall.private_enabled} />
            </div>
            <div class="setting-row">
              <label class="setting-label">Public profile <InfoTip text="Firewall on public networks." /></label>
              <Toggle id="fw-public" label="" bind:checked={createTemplateSettings.firewall.public_enabled} />
            </div>
          </div>
          <p class="muted">Default: block inbound, allow outbound. Custom rules managed separately.</p>
        </div>
      {:else if editorTabs === 'asr'}
        <div class="editor-section">
          <h4>Attack Surface Reduction Rules</h4>
          <p class="muted">Each rule: Off (disabled), Audit (logs only), Block (prevents).</p>
          <div class="asr-rules">
            {#each asrRules as rule (rule.guid)}
              <div class="asr-rule-row">
                <div class="asr-rule-info">
                  <strong>{rule.name}</strong>
                  <span class="asr-guid"><code>{rule.guid}</code></span>
                </div>
                <Select
                  id={`asr-${rule.guid}`}
                  label={rule.name}
                  bind:value={createTemplateSettings.asr[rule.guid]}
                  options={[
                    { value: 'off', label: 'Off' },
                    { value: 'audit', label: 'Audit' },
                    { value: 'block', label: 'Block' },
                  ]}
                />
              </div>
            {/each}
          </div>
        </div>
      {:else if editorTabs === 'exclusions'}
        <div class="editor-section">
          <h4>Defender Exclusions</h4>
          <p class="muted"><strong>Safety floor:</strong> Agent refuses drive roots, user profiles, Windows folder, temp folders, wildcards (*.*, *.exe), and process names without full paths. Each exclusion needs a reason and expires within 90 days.</p>

          <div class="exclusion-type">
            <h5>Path exclusions</h5>
            {#each createTemplateSettings.exclusions.paths as exc, i (exc.value)}
              <div class="exclusion-row">
                <Input id={`excl-path-${i}-value`} label="Path" placeholder="Full path (e.g. C:\\App\\)" bind:value={exc.value} maxlength={260} />
                <Input id={`excl-path-${i}-reason`} label="Reason" placeholder="Reason (required)" bind:value={exc.reason} maxlength={500} />
                <Input id={`excl-path-${i}-expires`} label="Expires" type="date" bind:value={exc.expires} />
                <Button variant="secondary" onclick={() => createTemplateSettings.exclusions.paths.splice(i, 1)}>Remove</Button>
              </div>
            {/each}
            <Button variant="secondary" onclick={() => createTemplateSettings.exclusions.paths.push({ value: '', reason: '', expires: '' })}>Add path</Button>
          </div>

          <div class="exclusion-type">
            <h5>Extension exclusions</h5>
            {#each createTemplateSettings.exclusions.extensions as exc, i (exc.value)}
              <div class="exclusion-row">
                <Input id={`excl-ext-${i}-value`} label="Extension" placeholder="Extension (e.g. .log)" bind:value={exc.value} maxlength={50} />
                <Input id={`excl-ext-${i}-reason`} label="Reason" placeholder="Reason (required)" bind:value={exc.reason} maxlength={500} />
                <Input id={`excl-ext-${i}-expires`} label="Expires" type="date" bind:value={exc.expires} />
                <Button variant="secondary" onclick={() => createTemplateSettings.exclusions.extensions.splice(i, 1)}>Remove</Button>
              </div>
            {/each}
            <Button variant="secondary" onclick={() => createTemplateSettings.exclusions.extensions.push({ value: '', reason: '', expires: '' })}>Add extension</Button>
          </div>

          <div class="exclusion-type">
            <h5>Process exclusions</h5>
            {#each createTemplateSettings.exclusions.processes as exc, i (exc.value)}
              <div class="exclusion-row">
                <Input id={`excl-proc-${i}-value`} label="Process path" placeholder="Full process path (e.g. C:\\App\\app.exe)" bind:value={exc.value} maxlength={260} />
                <Input id={`excl-proc-${i}-reason`} label="Reason" placeholder="Reason (required)" bind:value={exc.reason} maxlength={500} />
                <Input id={`excl-proc-${i}-expires`} label="Expires" type="date" bind:value={exc.expires} />
                <Button variant="secondary" onclick={() => createTemplateSettings.exclusions.processes.splice(i, 1)}>Remove</Button>
              </div>
            {/each}
            <Button variant="secondary" onclick={() => createTemplateSettings.exclusions.processes.push({ value: '', reason: '', expires: '' })}>Add process</Button>
          </div>
        </div>
      {:else if editorTabs === 'agent'}
        <div class="editor-section">
          <h4>Agent Settings</h4>
          <div class="settings-grid">
            <div class="setting-row">
              <label class="setting-label">Tray visible <InfoTip text="Show Ruru tray icon on device." /></label>
              <Toggle id="tray" label="" bind:checked={createTemplateSettings.agent.tray_visible} />
            </div>
            <div class="setting-row">
              <label class="setting-label">Who may start scans <InfoTip text="Admin only or all users." /></label>
              <Select id="scan-perms" label="Scan permissions" bind:value={createTemplateSettings.agent.scan_permissions} options={[{value: 'admin_only', label: 'Admin only'}, {value: 'all_users', label: 'All users'}]} />
            </div>
            <div class="setting-row">
              <label class="setting-label">Update channel <InfoTip text="Stable or canary (early access)." /></label>
              <Select id="update-channel" label="Update channel" bind:value={createTemplateSettings.agent.update_channel} options={[{value: 'stable', label: 'Stable'}, {value: 'canary', label: 'Canary'}]} />
            </div>
          </div>
        </div>
      {:else if editorTabs === 'vault'}
        <div class="editor-section">
          <h4>Ruru Vault Browser Extension</h4>
          <p class="muted">
            Deploy the Ruru password vault browser extension to managed devices via Chrome and Edge enterprise policy.
            Requires the Password Vault feature flag to be enabled on the installation.
          </p>
          <div class="settings-grid">
            <div class="setting-row">
              <label class="setting-label">Manage vault extension deployment <InfoTip text="Enable to let this template control browser extension deployment." /></label>
              <Toggle id="vault-managed" label="" bind:checked={createTemplateSettings.vault.managed} />
            </div>
            <div class="setting-row">
              <label class="setting-label">Deploy Ruru browser extension <InfoTip text="When on, the agent writes the extension ID to Chrome and Edge ExtensionInstallForcelist. Off by default." /></label>
              <Toggle id="vault-deploy" label="" bind:checked={createTemplateSettings.vault.deploy_extension} disabled={!createTemplateSettings.vault.managed} />
            </div>
          </div>
        </div>
      {:else if editorTabs === 'app-control'}
        <div class="editor-section">
          <h4>Application Control (WDAC)</h4>
          <p class="muted">Configure Windows Defender Application Control supplemental policies. Requires the Application Control feature flag.</p>
          <div class="empty-state">
            <p>Application control settings not configured for this template.</p>
            <p class="muted">Enable the Application Control feature flag to configure WDAC supplemental policies.</p>
          </div>
        </div>
      {/if}

      <div class="editor-actions">
        {#if createTemplateError}
          <div class="glass-notice glass-notice--warning" role="alert">{createTemplateError}</div>
        {/if}
        <Button variant="secondary" onclick={closeCreateTemplate} disabled={createTemplateSaving || createTemplateAwaitingPasskey}>Cancel</Button>
        {#if createTemplateAwaitingPasskey && !createTemplateStepUp}
          <Button onclick={prepareCreateTemplatePasskey} loading={createTemplateSaving}>
            {createTemplateSaving ? 'Preparing...' : 'Approve with passkey'}
          </Button>
        {:else if createTemplateStepUp}
          <Button onclick={saveCreateTemplate} loading={createTemplateSaving}>
            {createTemplateSaving ? 'Creating and assigning...' : 'Create and assign'}
          </Button>
        {:else}
          <Button variant="secondary" onclick={prepareCreateTemplatePasskey} disabled={createTemplateSaving}>
            Prepare passkey approval
          </Button>
        {/if}
      </div>
    </Modal>
  {/if}

{:else if activeTab === 'activity'}
  <ActivityPage clientId={client.id} />
  {:else if activeTab === 'reports'}
  <section class="card">
    <div class="alert-header">
      <h3>Monthly Compliance Reports</h3>
    </div>
    {#if !snapshotsLoaded}
      <div class="glass-notice">
        Monthly compliance reports are not loaded.
        {#if monthlyReportSettings?.enabled}
          <p>Reports are scheduled to run on day {monthlyReportSettings.day_of_month} of each month.</p>
        {:else}
          <p>Monthly compliance reports are not enabled for your Company.</p>
        {/if}
      </div>
      <div class="glass-action-row">
        <Button variant="secondary" onclick={loadSnapshots} loading={snapshotsLoading} disabled={snapshotsLoading}>
          {snapshotsLoading ? 'Loading...' : 'Load reports'}
        </Button>
        {#if !monthlyReportSettings?.enabled}
          <Button variant="primary" onclick={() => { activeTab = 'settings'; activeSettingsTab = 'reports'; }}>
            Configure monthly reports
          </Button>
        {/if}
      </div>
    {:else if snapshotsLoading}
      <Skeleton lines={5} label="Loading reports" />
    {:else if snapshotsErr}
      <div class="glass-notice glass-notice--warning" role="alert">{snapshotsErr}</div>
      <div class="glass-action-row">
        <Button variant="secondary" onclick={loadSnapshots} loading={snapshotsLoading} disabled={snapshotsLoading}>
          Retry
        </Button>
      </div>
    {:else if monthlyReportSnapshots.length === 0}
      <div class="glass-notice">
        No monthly compliance reports generated yet.
        {#if monthlyReportSettings?.enabled}
          <p>Reports are scheduled to run on day {monthlyReportSettings.day_of_month} of each month.</p>
        {:else}
          <p>Monthly compliance reports are not enabled for your Company.</p>
        {/if}
      </div>
      <div class="glass-action-row">
        <Button variant="secondary" onclick={loadSnapshots} loading={snapshotsLoading} disabled={snapshotsLoading}>
          Refresh
        </Button>
        {#if !monthlyReportSettings?.enabled}
          <Button variant="primary" onclick={() => { activeTab = 'settings'; activeSettingsTab = 'reports'; }}>
            Configure monthly reports
          </Button>
        {/if}
      </div>
    {:else}
      <Table
        columns={[
          { key: 'period', label: 'Period' },
          { key: 'detail', label: 'Detail Level' },
          { key: 'generated', label: 'Generated' },
          { key: 'size', label: 'PDF Size' },
          { key: 'actions', label: 'Actions' },
        ]}
        rows={monthlyReportSnapshots.map((snap) => ({
          id: snap.id,
          period_start: snap.period_start,
          period_end: snap.period_end,
          detail_level: snap.detail_level,
          generated_at: snap.generated_at,
          pdf_size_bytes: snap.pdf_size_bytes,
        }))}
        caption="Monthly compliance report snapshots for your Company"
      >
        {#snippet cell(row, key)}
          {#if key === 'period'}
            <strong>{new Date(String(row.period_start)).toLocaleDateString()}</strong> &ndash; {new Date(String(row.period_end)).toLocaleDateString()}
          {:else if key === 'detail'}
            <Badge>{String(row.detail_level)}</Badge>
          {:else if key === 'generated'}
            {new Date(String(row.generated_at)).toLocaleString()}
          {:else if key === 'size'}
            {(Number(row.pdf_size_bytes ?? 0) / 1024).toFixed(1)} KB
          {:else if key === 'actions'}
            <div class="glass-action-row" style="gap: var(--glass-space-2);">
              <Button variant="secondary" size="sm" onclick={() => {
                const url = `/api/v1/clients/${client.id}/reports/monthly/snapshots/${String(row.id)}`;
                window.open(url, '_blank');
              }}>
                Download PDF
              </Button>
              <Button variant="secondary" size="sm" onclick={() => {
                const url = `/api/v1/clients/${client.id}/reports/monthly/snapshots/${String(row.id)}/json`;
                window.open(url, '_blank');
              }}>
                View JSON
              </Button>
            </div>
          {/if}
        {/snippet}
      </Table>
      <div class="glass-action-row">
        <Button variant="secondary" onclick={loadSnapshots} loading={snapshotsLoading} disabled={snapshotsLoading}>
          Refresh
        </Button>
      </div>
    {/if}
  </section>
  {:else if activeTab === 'settings'}
  {#if activeSettingsTab === 'profile'}
    <ClientProfileSettings {client} {currentAdmin} {installMode} onSaved={onClientUpdated} />
  {:else if activeSettingsTab === 'sites'}
    <ClientSitesSettings clientId={client.id} {currentAdmin} onSaved={onClientUpdated} />
  {:else if activeSettingsTab === 'recipients'}
    <ClientRecipientsSettings clientId={client.id} {currentAdmin} onSaved={onClientUpdated} />
  {:else if activeSettingsTab === 'email'}
    <ClientEmailSettings clientId={client.id} {currentAdmin} onSaved={onClientUpdated} clientEmailSettings={clientEmailSettings ?? undefined} />
  {:else if activeSettingsTab === 'reports'}
    <MonthlyReportSettingsPanel clientId={client.id} {currentAdmin} onSaved={handleClientUpdated} initialSettings={monthlyReportSettings} />
  {:else if activeSettingsTab === 'exposure'}
    <ExposureMonitoringSettings clientId={client.id} {currentAdmin} onSaved={onClientUpdated} />
  {:else if activeSettingsTab === 'email-connectors'}
    <EmailConnectorsSettings clientId={client.id} {currentAdmin} onSaved={onClientUpdated} />
  {:else if activeSettingsTab === 'privacy'}
    <div class="settings-tab-wrapper">
      <PrivacySettingsPage
        tenantId={client.id}
        tenantName={client.name}
        onBack={() => activeSettingsTab = 'profile'}
      />
    </div>
  {:else if activeSettingsTab === 'users'}
    <ClientUsersSettings
      clientId={client.id}
      clientName={client.name}
      {currentAdmin}
    />
  {:else if activeSettingsTab === 'features'}
    <ClientFeaturesSettings clientId={client.id} {currentAdmin} />
  {:else if activeSettingsTab === 'remote-relay'}
    <ClientRemoteRelaySettings clientId={client.id} {currentAdmin} />
  {:else if activeSettingsTab === 'web-filtering-profiles'}
    <div class="settings-tab-wrapper">
      <KidsProfilesPage
        tenantId={client.id}
        tenantName={client.name}
        onBack={() => activeSettingsTab = 'profile'}
      />
    </div>
  {/if}
{/if}

<style>
  .glass-breadcrumbs {
    display: flex;
    align-items: center;
    gap: var(--glass-space-2);
    padding: var(--glass-space-3) 0;
    font-size: var(--glass-type-sm);
    color: var(--glass-text-muted);
  }
  .glass-breadcrumbs ol {
    display: flex;
    align-items: center;
    gap: var(--glass-space-2);
    margin: 0;
    padding: 0;
    list-style: none;
  }
  .glass-breadcrumbs a {
    color: var(--glass-aurora-teal);
    text-decoration: none;
  }
  .glass-breadcrumbs a:hover {
    text-decoration: underline;
  }
  .glass-breadcrumbs .separator {
    color: var(--glass-text-muted);
  }
  .glass-breadcrumbs [aria-current="page"] {
    color: var(--glass-text-primary);
    font-weight: var(--glass-weight-medium);
  }
  .tabs-container {
    margin-top: var(--glass-space-2);
  }
  .settings-submenu {
    margin-top: var(--glass-space-3);
    padding-top: var(--glass-space-3);
    border-top: 1px solid rgba(255, 255, 255, 0.08);
  }
  .glass-action-row {
    display: flex;
    gap: var(--glass-space-3);
    align-items: center;
    flex-wrap: wrap;
  }
  .client-stats {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: var(--glass-space-4);
    margin-bottom: var(--glass-space-5);
  }
  @media (max-width: 900px) {
    .client-stats {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }
  @media (max-width: 520px) {
    .client-stats {
      grid-template-columns: 1fr;
    }
  }
  .metric-value {
    font-size: var(--glass-type-32);
    font-weight: 700;
    color: var(--glass-text-primary);
    line-height: 1.2;
  }
  .metric-label {
    font-size: var(--glass-type-sm);
    color: var(--glass-text-secondary);
    margin-top: var(--glass-space-1);
  }
  .threats-patches-tabs {
    margin-bottom: var(--glass-space-4);
  }
  .alert-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: var(--glass-space-4);
  }
  .alert-header h3 {
    margin: 0;
    font-size: var(--glass-type-md);
  }
  .card-desc {
    color: var(--glass-text-secondary);
    margin-bottom: var(--glass-space-4);
    font-size: var(--glass-type-sm);
  }
  .checklist {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-3);
  }
  .checklist-item {
    display: flex;
    align-items: flex-start;
    gap: var(--glass-space-3);
    padding: var(--glass-space-3);
    background: var(--glass-surface-fill-dense);
    border-radius: var(--glass-radius-sm);
  }
  .check-icon {
    display: flex;
    align-items: center;
    justify-content: center;
    width: 24px;
    height: 24px;
    border-radius: var(--glass-radius-full);
    font-size: var(--glass-type-sm);
    font-weight: 600;
    flex-shrink: 0;
  }
  .check-icon.done {
    background: var(--glass-status-protected-bg);
    color: var(--glass-status-protected);
  }
  .check-icon.pending {
    background: var(--glass-surface-fill);
    color: var(--glass-text-muted);
  }
  .checklist-item strong {
    display: block;
    font-size: var(--glass-type-sm);
    color: var(--glass-text-primary);
  }
  .check-desc {
    display: block;
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
    margin-top: 2px;
  }
  .meta-line {
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
    margin-top: 2px;
  }
  .muted {
    color: var(--glass-text-muted);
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
  .policy-actions {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-3);
    margin-top: var(--glass-space-4);
    padding: var(--glass-space-4);
    background: var(--glass-surface-fill-dense);
    border-radius: var(--glass-radius-sm);
  }
  .policy-actions .setting-label {
    font-weight: var(--glass-weight-medium);
    font-size: var(--glass-type-sm);
    color: var(--glass-text-secondary);
  }
  .editor-tabs {
    margin: var(--glass-space-4) 0;
  }
  .editor-section {
    display: grid;
    gap: var(--glass-space-4);
  }
  .editor-section h4 {
    margin: 0 0 var(--glass-space-2);
    font-size: var(--glass-type-md);
  }
  .settings-grid {
    display: grid;
    gap: var(--glass-space-3);
  }
  .setting-row {
    display: flex;
    align-items: center;
    gap: var(--glass-space-3);
    flex-wrap: wrap;
  }
  .setting-label {
    font-weight: var(--glass-weight-medium);
    font-size: var(--glass-type-sm);
    display: flex;
    align-items: center;
    gap: var(--glass-space-1);
    min-width: 0;
    overflow-wrap: anywhere;
  }
  .scan-schedule {
    display: flex;
    gap: var(--glass-space-2);
    flex-wrap: wrap;
  }
  .asr-rules {
    display: grid;
    gap: var(--glass-space-3);
  }
  .asr-rule-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: var(--glass-space-3);
    padding: var(--glass-space-3);
    background: var(--glass-surface-fill-dense);
    border-radius: var(--glass-radius-sm);
    flex-wrap: wrap;
  }
  .asr-rule-info {
    display: grid;
    gap: 2px;
    min-width: 0;
    overflow-wrap: anywhere;
  }
  .asr-guid {
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
  }
  .exclusion-type {
    display: grid;
    gap: var(--glass-space-3);
  }
  .exclusion-type h5 {
    margin: var(--glass-space-3) 0 var(--glass-space-2);
    font-size: var(--glass-type-sm);
  }
  .exclusion-row {
    display: flex;
    gap: var(--glass-space-2);
    flex-wrap: wrap;
    align-items: center;
  }
  .editor-actions {
    display: flex;
    justify-content: flex-end;
    gap: var(--glass-space-2);
    padding-top: var(--glass-space-4);
    border-top: 1px solid rgba(255, 255, 255, 0.1);
  }
  .empty-state {
    padding: var(--glass-space-4);
    background: var(--glass-surface-fill-dense);
    border-radius: var(--glass-radius-sm);
    color: var(--glass-text-muted);
  }
  .empty-state p {
    margin: 0 0 var(--glass-space-2);
  }
  .settings-tab-wrapper {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-4);
  }
  .exposure-summary {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: var(--glass-space-3);
    margin-top: var(--glass-space-3);
  }
  .exposure-metric {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-1);
  }
  .exposure-value {
    font-size: var(--glass-type-2xl);
    font-weight: var(--glass-weight-bold);
    color: var(--glass-text-primary);
  }
  .exposure-label {
    font-size: var(--glass-type-xs);
    color: var(--glass-text-secondary);
  }
  .exposure-action {
    display: flex;
    gap: var(--glass-space-2);
    margin-top: var(--glass-space-2);
  }
</style>
