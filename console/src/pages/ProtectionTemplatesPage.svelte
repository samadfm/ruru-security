<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import {
    Button,
    Card,
    PageHeader,
    EmptyState,
    Skeleton,
    InfoTip,
    Modal,
    Tabs,
    Toggle,
    Input,
    Select,
    Badge,
    Table,
  } from '../lib/ui';
  import help from '../lib/help/protection-templates';
  import {
    ruruApi,
    type ApiClient,
    type ApiPolicyTemplate,
    type ApiPolicyTemplateVersion,
    type ApiClientPolicyAssignment,
    type ApiStepUpProof,
    type ApiAppControlSettings,
    performPasskeyStepUp,
  } from '../lib/api';
  import { asrRules, getDefaultAsrSettings } from '../lib/asr-rules';


  // Editor settings types
  interface DefenderSettings {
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
  }

  interface FirewallSettings {
    managed: boolean;
    domain_enabled: boolean;
    private_enabled: boolean;
    public_enabled: boolean;
  }

  interface ExclusionEntry {
    value: string;
    reason: string;
    expires: string;
  }

  interface ExclusionSettings {
    paths: ExclusionEntry[];
    extensions: ExclusionEntry[];
    processes: ExclusionEntry[];
  }

  interface AgentSettings {
    tray_visible: boolean;
    scan_permissions: 'admin_only' | 'all_users';
    update_channel: 'stable' | 'canary';
  }

  interface VaultSettings {
    managed: boolean;
    deploy_extension: boolean;
    chrome_extension_id: string;
    edge_extension_id: string;
  }

  interface EditorSettings {
    defender: DefenderSettings;
    firewall: FirewallSettings;
    asr: Record<string, 'off' | 'audit' | 'block'>;
    exclusions: ExclusionSettings;
    agent: AgentSettings;
    vault: VaultSettings;
    [key: string]: unknown;
  }

  import type { PageId } from '../lib/types';

  interface Props {
    client: ApiClient;
    onNavigate: (page: PageId) => void;
    onSaved: () => Promise<void>;
  }

  let { client, onNavigate: _onNavigate, onSaved }: Props = $props();

  let templates = $state<ApiPolicyTemplate[]>([]);
  let versions = $state<Record<string, ApiPolicyTemplateVersion[]>>({});
  let assignment = $state<{ assigned: boolean; assignment?: ApiClientPolicyAssignment }>({ assigned: false });
  let loading = $state(true);
  let error = $state('');
  let deleteError = $state('');

  // Template editor state
  let editingTemplate = $state<ApiPolicyTemplate | null>(null);
  let editorSettings = $state<EditorSettings>({
    defender: getDefaultDefenderSettings(),
    firewall: getDefaultFirewallSettings(),
    asr: getDefaultAsrSettings(),
    exclusions: { paths: [], extensions: [], processes: [] },
    agent: getDefaultAgentSettings(),
    vault: getDefaultVaultSettings(),
  });
  let editorTabs = $state<'defender' | 'firewall' | 'asr' | 'exclusions' | 'agent' | 'vault' | 'app-control'>('defender');
  let appControlSettings = $state<ApiAppControlSettings | null>(null);
  let changeSummary = $state('');
  let editorSaving = $state(false);
  let editorError = $state('');
  let showEditor = $state(false);
  let stepUpProof = $state<ApiStepUpProof | null>(null);
  let awaitingPasskey = $state(false);

  const templateTabs = [
    { id: 'defender', label: 'Threat prevention' },
    { id: 'firewall', label: 'Firewall' },
    { id: 'asr', label: 'Attack surface reduction' },
    { id: 'exclusions', label: 'Exclusions' },
    { id: 'agent', label: 'Agent' },
    { id: 'vault', label: 'Vault extension' },
    { id: 'app-control', label: 'Application control' },
  ];

  onMount(() => {
    void load();
  });

  async function load(): Promise<void> {
    loading = true;
    error = '';
    try {
      const [templatesRes, assignmentRes] = await Promise.all([
        ruruApi.listPolicyTemplates(),
        ruruApi.getClientPolicyAssignment(client.id),
      ]);
      templates = templatesRes.templates ?? [];
      assignment = assignmentRes;
      for (const t of templates) {
        const vRes = await ruruApi.listPolicyTemplateVersions(t.id);
        versions[t.id] = vRes.versions ?? [];
      }
    } catch (err) {
      error = err instanceof Error ? err.message : 'Could not load templates.';
    } finally {
      loading = false;
    }
  }

  async function openEditor(template: ApiPolicyTemplate): Promise<void> {
    editingTemplate = template;
    const s = template.settings as Record<string, unknown>;
    const defenderSrc = s.defender as Record<string, unknown> | undefined;
    const puaVal = defenderSrc?.pua_blocking;
    const sigVal = defenderSrc?.signature_update_interval_hours;
    editorSettings = {
      defender: {
        ...getDefaultDefenderSettings(),
        ...(s.defender as Partial<DefenderSettings>),
        pua_blocking: (puaVal === 'false' ? 'false' : 'true') as 'true' | 'false',
        signature_update_interval_hours: String(sigVal ?? '4'),
      },
      firewall: { ...getDefaultFirewallSettings(), ...(s.firewall as Partial<FirewallSettings>) },
      asr: { ...getDefaultAsrSettings(), ...(s.asr as Record<string, 'off' | 'audit' | 'block'>) },
      exclusions: { ...{ paths: [], extensions: [], processes: [] }, ...(s.exclusions as Partial<ExclusionSettings>) },
      agent: { ...getDefaultAgentSettings(), ...(s.agent as Partial<AgentSettings>) },
      vault: { ...getDefaultVaultSettings(), ...(s.vault as Partial<VaultSettings>) },
    };
    editorTabs = 'defender';
    changeSummary = '';
    editorError = '';
    stepUpProof = null;
    awaitingPasskey = false;
    appControlSettings = null;
    showEditor = true;
    try {
      const ac = await ruruApi.getAppControlSettings(template.id);
      appControlSettings = ac;
    } catch {
      appControlSettings = null;
    }
  }

  function closeEditor(): void {
    if (editorSaving) return;
    showEditor = false;
    editingTemplate = null;
    editorSettings = {
      defender: getDefaultDefenderSettings(),
      firewall: getDefaultFirewallSettings(),
      asr: getDefaultAsrSettings(),
      exclusions: { paths: [], extensions: [], processes: [] },
      agent: getDefaultAgentSettings(),
      vault: getDefaultVaultSettings(),
    };
    appControlSettings = null;
  }

  function getDefaultDefenderSettings(): DefenderSettings {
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

  function getDefaultFirewallSettings(): FirewallSettings {
    return {
      managed: true,
      domain_enabled: true,
      private_enabled: true,
      public_enabled: true,
    };
  }

  function getDefaultAgentSettings(): AgentSettings {
    return {
      tray_visible: true,
      scan_permissions: 'admin_only',
      update_channel: 'stable',
    };
  }

  function getDefaultVaultSettings(): VaultSettings {
    return {
      managed: false,
      deploy_extension: false,
      chrome_extension_id: '',
      edge_extension_id: '',
    };
  }

  function getChangeSummary(): string[] {
    const changes: string[] = [];
    if (!editingTemplate) return changes;
    changes.push(`Editing template "${editingTemplate.name}" (v${editingTemplate.version})`);

    const originalSettings = editingTemplate.settings as Record<string, unknown>;
    const diffs = computeSettingsDiff(originalSettings, editorSettings);
    if (diffs.length === 0) {
      changes.push('No changes');
    } else {
      changes.push(...diffs);
    }
    return changes;
  }

  function computeSettingsDiff(
    original: Record<string, unknown>,
    current: Record<string, unknown>,
    prefix = ''
  ): string[] {
    const diffs: string[] = [];
    const allKeys = new Set([...Object.keys(original), ...Object.keys(current)]);

    for (const key of allKeys) {
      const origVal = original[key];
      const currVal = current[key];
      const path = prefix ? `${prefix}.${key}` : key;

      if (origVal === undefined && currVal !== undefined) {
        diffs.push(`Added ${path}`);
      } else if (origVal !== undefined && currVal === undefined) {
        diffs.push(`Removed ${path}`);
      } else if (isPlainObject(origVal) && isPlainObject(currVal)) {
        diffs.push(...computeSettingsDiff(origVal as Record<string, unknown>, currVal as Record<string, unknown>, path));
      } else if (Array.isArray(origVal) && Array.isArray(currVal)) {
        if (arraysDiffer(origVal, currVal)) {
          diffs.push(`Modified ${path} (array length: ${origVal.length} → ${currVal.length})`);
        }
      } else if (origVal !== currVal) {
        diffs.push(`Changed ${path}: ${formatValue(origVal)} → ${formatValue(currVal)}`);
      }
    }
    return diffs;
  }

  function isPlainObject(val: unknown): val is Record<string, unknown> {
    return val !== null && typeof val === 'object' && !Array.isArray(val) && val.constructor === Object;
  }

  function arraysDiffer(a: unknown[], b: unknown[]): boolean {
    if (a.length !== b.length) return true;
    for (let i = 0; i < a.length; i++) {
      if (isPlainObject(a[i]) && isPlainObject(b[i])) {
        if (computeSettingsDiff(a[i] as Record<string, unknown>, b[i] as Record<string, unknown>).length > 0) return true;
      } else if (a[i] !== b[i]) {
        return true;
      }
    }
    return false;
  }

  function formatValue(val: unknown): string {
    if (val === undefined) return 'undefined';
    if (val === null) return 'null';
    if (typeof val === 'object') return JSON.stringify(val);
    return String(val);
  }

  async function preparePasskeyStepUp(): Promise<void> {
    if (!editingTemplate) return;
    awaitingPasskey = true;
    editorError = '';
    try {
      const payload = {
        name: editingTemplate.name,
        description: editingTemplate.description,
        settings: editorSettings,
      };
      const actionType = editingTemplate.id === '' ? 'policy_template.create' : 'policy_template.update';
      const stepUpPayload: Record<string, unknown> = {
        payload,
        change_summary: changeSummary,
      };
      if (editingTemplate.id !== '') {
        stepUpPayload.template_id = editingTemplate.id;
      }
      stepUpProof = await performPasskeyStepUp(actionType, stepUpPayload);
    } catch (err) {
      awaitingPasskey = false;
      editorError = err instanceof Error ? err.message : 'Passkey step up failed.';
    }
  }

  async function saveTemplate(): Promise<void> {
    if (!editingTemplate || !stepUpProof) {
      await preparePasskeyStepUp();
      if (!stepUpProof) return;
    }
    editorSaving = true;
    editorError = '';
    try {
      const t = editingTemplate!;
      const payload = {
        name: t.name,
        description: t.description,
        settings: editorSettings,
      };
      if (t.id === '') {
        await ruruApi.createPolicyTemplate(payload, stepUpProof!);
      } else {
        await ruruApi.updatePolicyTemplate(t.id, payload, changeSummary, stepUpProof!);
      }
      closeEditor();
      await load();
      await onSaved();
    } catch (err) {
      editorError = err instanceof Error ? err.message : 'Could not save template.';
    } finally {
      editorSaving = false;
      awaitingPasskey = false;
      stepUpProof = null;
    }
  }

  function createTemplate(): void {
    const tenantId = templates[0]?.tenant_id ?? '';
    const newTemplate: ApiPolicyTemplate = {
      id: '',
      tenant_id: tenantId,
      name: 'New Template',
      description: '',
      is_builtin: false,
      created_by: '',
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
      version: 1,
      settings: {},
    };
    openEditor(newTemplate);
  }

  function copyTemplate(template: ApiPolicyTemplate): void {
    openEditor({ ...template, id: '', name: `${template.name} (copy)`, description: template.description, version: 1, is_builtin: false });
  }

  async function deleteTemplate(template: ApiPolicyTemplate): Promise<void> {
    if (!confirm(`Delete template "${template.name}"? This cannot be undone.`)) return;
    deleteError = '';
    try {
      const stepUpProof = await performPasskeyStepUp('policy_template.delete', {
        template_id: template.id,
        template_version: template.version,
      });
      await ruruApi.deletePolicyTemplate(template.id, stepUpProof);
      await load();
    } catch (err) {
      deleteError = err instanceof Error ? err.message : 'Could not delete template.';
    }
  }

  function formatDate(iso: string): string {
    const ms = Date.parse(iso);
    return Number.isFinite(ms) ? new Date(ms).toLocaleString() : iso;
  }
</script>

{#if loading}
  <PageHeader title="Policy templates" detail="Create, edit, and assign policy templates." {help} />
  <Card><Skeleton lines={10} label="Loading templates" /></Card>
{:else if error}
  <PageHeader title="Policy templates" detail="Create, edit, and assign policy templates." {help} />
  <Card><EmptyState title="Could not load templates" detail={error}>{#snippet action()}<Button onclick={load}>Try again</Button>{/snippet}</EmptyState></Card>
{:else}
  <PageHeader title="Policy templates" detail="Create, edit, and assign policy templates." {help} />

  <!-- Templates list -->
  <Card heading="Policy templates">
    <div class="glass-action-row">
      <Button onclick={createTemplate}>Create custom template</Button>
    </div>
    <p class="glass-muted">Built in templates are read only. Copy to create your own.</p>
    {#if deleteError}
      <div class="glass-error-banner" role="alert">{deleteError}</div>
    {/if}
    <Table
      columns={[
        { key: 'name', label: 'Name', sortable: false },
        { key: 'type', label: 'Type', sortable: false },
        { key: 'version', label: 'Version', sortable: false },
        { key: 'description', label: 'Description', sortable: false },
        { key: 'updated', label: 'Updated', sortable: false, nowrap: true },
        { key: 'actions', label: 'Actions', sortable: false },
      ]}
      rows={templates.map((template) => ({
        id: template.id,
        name: template.name,
        nameIsBuiltin: template.is_builtin,
        type: template.is_builtin ? 'Built in' : 'Custom',
        typeTone: template.is_builtin ? 'info' : 'protected',
        version: `v${template.version}`,
        description: template.description || 'No description',
        updated: formatDate(template.updated_at),
      }))}
      caption="Policy templates with name, type, version, description, updated time, and actions"
    >
      {#snippet cell(row, col)}
        {#if col === 'name'}
          <div class="glass-template-name">
            {row.name ?? ''}
            {#if row.nameIsBuiltin}
              <span class="glass-lock-icon" aria-label="Built in template, read only"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="11" width="18" height="11" rx="2" ry="2" /><path d="M7 11V7a5 5 0 0 1 10 0v4" /></svg></span>
            {/if}
          </div>
        {:else if col === 'type'}
          <Badge tone={row.typeTone === 'info' ? 'info' : 'protected'}>{row.type}</Badge>
        {:else if col === 'actions'}
          <div class="glass-action-buttons">
            {#if row.nameIsBuiltin}
              <Button variant="secondary" onclick={() => { const t = templates.find((x) => x.id === String(row.id)); if (t) void openEditor(t as ApiPolicyTemplate); }}>View</Button>
            {:else}
              <Button variant="secondary" onclick={() => { const t = templates.find((x) => x.id === String(row.id)); if (t) void openEditor(t as ApiPolicyTemplate); }}>Edit</Button>
              <Button variant="secondary" onclick={() => { const t = templates.find((x) => x.id === String(row.id)); if (t) void copyTemplate(t); }}>Copy as custom</Button>
              <Button variant="secondary" onclick={() => { const t = templates.find((x) => x.id === String(row.id)); if (t) void deleteTemplate(t); }}>Delete</Button>
            {/if}
          </div>
        {:else}
          {row[col] ?? ''}
        {/if}
      {/snippet}
    </Table>
  </Card>

  <!-- Client assignment -->
  <Card heading="Client policy assignment">
    {#if assignment.assigned && assignment.assignment}
      <div class="glass-assignment-info">
        <p><strong>Assigned template:</strong> {assignment.assignment.template_id} (v{assignment.assignment.template_version})</p>
        <p><strong>Assigned by:</strong> {assignment.assignment.assigned_by}</p>
        <p><strong>Assigned at:</strong> {formatDate(assignment.assignment.assigned_at)}</p>
        <Button variant="secondary" onclick={() => { /* change assignment */ }}>Change assignment</Button>
      </div>
    {:else}
      <p class="glass-muted">No policy template assigned to your Company.</p>
      <Button variant="secondary" onclick={() => { /* assign */ }}>Assign template</Button>
    {/if}
  </Card>

  <!-- Devices using templates -->
  <Card heading="Devices using templates">
    <p class="glass-muted">Per device overrides and effective template display (B-055 section 1.5).</p>
    <div class="glass-device-state-notice">
      <p>Device policy override requires agent reporting. Devices inherit your Company template unless overridden.</p>
    </div>
  </Card>
{/if}

<!-- Template Editor Modal -->
{#if showEditor && editingTemplate}
  <Modal open={showEditor} title={editingTemplate.is_builtin ? `View: ${editingTemplate.name}` : `Edit: ${editingTemplate.name}`} onclose={closeEditor}>
    <div class="glass-editor-content">
      <Tabs tabs={templateTabs} active={editorTabs} onchange={(id) => editorTabs = id as 'defender' | 'firewall' | 'asr' | 'exclusions' | 'agent'} />

      <!-- Defender / Threat Prevention tab -->
      {#if editorTabs === 'defender'}
        <div class="glass-editor-section">
          <h4 class="glass-editor-section-title">Microsoft Defender</h4>
          <div class="glass-settings-grid">
            <div class="glass-setting-row">
              <label class="glass-setting-label">Real time protection <InfoTip text="Continuously monitors files and processes. Always enforced on." /></label>
              <Toggle id="rtp" label="" bind:checked={editorSettings.defender.real_time_protection} disabled={true} />
            </div>
            <div class="glass-setting-row">
              <label class="glass-setting-label">Behavior monitoring <InfoTip text="Detects suspicious behavior patterns." /></label>
              <Toggle id="bm" label="" bind:checked={editorSettings.defender.behavior_monitoring} disabled={editingTemplate.is_builtin} />
            </div>
            <div class="glass-setting-row">
              <label class="glass-setting-label">Cloud delivered protection <InfoTip text="Uses Microsoft cloud for faster threat blocking." /></label>
              <Toggle id="cp" label="" bind:checked={editorSettings.defender.cloud_protection} disabled={editingTemplate.is_builtin} />
            </div>
            <div class="glass-setting-row">
              <label class="glass-setting-label">Automatic sample submission <InfoTip text="Sends safe samples to Microsoft." /></label>
              <Toggle id="ass" label="" bind:checked={editorSettings.defender.automatic_sample_submission} disabled={editingTemplate.is_builtin} />
            </div>
            <div class="glass-setting-row">
              <label class="glass-setting-label">PUA blocking <InfoTip text="Blocks potentially unwanted applications." /></label>
              <Select id="pua" label="PUA blocking" bind:value={editorSettings.defender.pua_blocking} options={[{value: 'true', label: 'Block'}, {value: 'false', label: 'Off'}]} disabled={editingTemplate.is_builtin} />
            </div>
            <div class="glass-setting-row">
              <label class="glass-setting-label">Network Protection <InfoTip text="Blocks malicious IPs/domains across all browsers and apps." /></label>
              <Toggle id="np" label="" bind:checked={editorSettings.defender.network_protection} disabled={editingTemplate.is_builtin} />
            </div>
            <div class="glass-setting-row">
              <label class="glass-setting-label">SmartScreen for Edge <InfoTip text="Blocks malicious sites/downloads in Edge." /></label>
              <Toggle id="sse" label="" bind:checked={editorSettings.defender.smart_screen_enabled} disabled={editingTemplate.is_builtin} />
            </div>
            <div class="glass-setting-row">
              <label class="glass-setting-label">Prevent SmartScreen prompt override <InfoTip text="Stops users bypassing SmartScreen for files." /></label>
              <Toggle id="pspo" label="" bind:checked={editorSettings.defender.prevent_smart_screen_prompt_override} disabled={editingTemplate.is_builtin} />
            </div>
            <div class="glass-setting-row">
              <label class="glass-setting-label">SmartScreen for apps/files (shell) <InfoTip text="Checks files launched from Windows shell." /></label>
              <Toggle id="ssis" label="" bind:checked={editorSettings.defender.enable_smart_screen_in_shell} disabled={editingTemplate.is_builtin} />
            </div>
            <div class="glass-setting-row">
              <label class="glass-setting-label">Cloud block level <InfoTip text="Default: standard. High: more aggressive. High plus: even more. Zero tolerance: blocks unknown." /></label>
              <Select id="cbl" label="Cloud block level" bind:value={editorSettings.defender.cloud_block_level} options={[{value: 'default', label: 'Default'}, {value: 'high', label: 'High'}, {value: 'high_plus', label: 'High plus'}, {value: 'zero_tolerance', label: 'Zero tolerance'}]} disabled={editingTemplate.is_builtin} />
            </div>
            <div class="glass-setting-row">
              <label class="glass-setting-label">Scheduled scan <InfoTip text="Quick daily or full weekly at set time." /></label>
              <div class="glass-scan-schedule">
                <Select id="scan-type" label="Scan type" bind:value={editorSettings.defender.scheduled_scan.type} options={[{value: 'quick', label: 'Quick'}, {value: 'full', label: 'Full'}]} disabled={editingTemplate.is_builtin} />
                <Select id="scan-freq" label="Frequency" bind:value={editorSettings.defender.scheduled_scan.frequency} options={[{value: 'daily', label: 'Daily'}, {value: 'weekly', label: 'Weekly'}]} disabled={editingTemplate.is_builtin} />
                <Input id="scan-time" label="Time" type="time" bind:value={editorSettings.defender.scheduled_scan.time} placeholder="HH:MM" disabled={editingTemplate.is_builtin} />
              </div>
            </div>
            <div class="glass-setting-row">
              <label class="glass-setting-label">Signature update interval (hours) <InfoTip text="How often to check for new signatures." /></label>
              <Input id="sig-interval" label="Interval (hours)" type="number" value={editorSettings.defender.signature_update_interval_hours} placeholder="4" min="1" max="168" disabled={editingTemplate.is_builtin} />
            </div>
            <div class="glass-setting-row">
              <label class="glass-setting-label">Controlled folder access <InfoTip text="Audit logs violations. Block prevents changes. Block requires 7 days audit first." /></label>
              <Select id="cfa" label="Controlled folder access" bind:value={editorSettings.defender.controlled_folder_access} options={[{value: 'off', label: 'Off'}, {value: 'audit', label: 'Audit'}, {value: 'block', label: 'Block'}]} disabled={editingTemplate.is_builtin} />
            </div>
          </div>
        </div>
      {/if}

      <!-- Firewall tab -->
      {#if editorTabs === 'firewall'}
        <div class="glass-editor-section">
          <h4 class="glass-editor-section-title">Windows Firewall</h4>
          <div class="glass-settings-grid">
            <div class="glass-setting-row">
              <label class="glass-setting-label">Domain profile <InfoTip text="Firewall on domain networks." /></label>
              <Toggle id="fw-domain" label="" bind:checked={editorSettings.firewall.domain_enabled} disabled={editingTemplate.is_builtin} />
            </div>
            <div class="glass-setting-row">
              <label class="glass-setting-label">Private profile <InfoTip text="Firewall on private (home/work) networks." /></label>
              <Toggle id="fw-private" label="" bind:checked={editorSettings.firewall.private_enabled} disabled={editingTemplate.is_builtin} />
            </div>
            <div class="glass-setting-row">
              <label class="glass-setting-label">Public profile <InfoTip text="Firewall on public networks." /></label>
              <Toggle id="fw-public" label="" bind:checked={editorSettings.firewall.public_enabled} disabled={editingTemplate.is_builtin} />
            </div>
          </div>
          <p class="glass-muted">Default: block inbound, allow outbound. Custom rules managed separately (B-035).</p>
        </div>
      {/if}

      <!-- ASR tab -->
      {#if editorTabs === 'asr'}
        <div class="glass-editor-section">
          <h4 class="glass-editor-section-title">Attack Surface Reduction Rules</h4>
          <p class="glass-muted">Each rule: Off (disabled), Audit (logs only), Block (prevents). Recommended template blocks high confidence rules, audits others.</p>
          <div class="glass-asr-rules">
            {#each asrRules as rule (rule.guid)}
              <div class="glass-asr-rule-row">
                <div class="glass-asr-rule-info">
                  <strong>{rule.name}</strong>
                  <span class="glass-asr-guid"><code>{rule.guid}</code></span>
                </div>
                <Select
                  id={`asr-${rule.guid}`}
                  label={rule.name}
                  bind:value={editorSettings.asr[rule.guid]}
                  options={[
                    { value: 'off', label: 'Off' },
                    { value: 'audit', label: 'Audit' },
                    { value: 'block', label: 'Block' },
                  ]}
                  disabled={editingTemplate.is_builtin}
                />
              </div>
            {/each}
          </div>
        </div>
      {/if}

      <!-- Exclusions tab -->
      {#if editorTabs === 'exclusions'}
        <div class="glass-editor-section">
          <h4 class="glass-editor-section-title">Defender Exclusions</h4>
          <p class="glass-muted"><strong>Safety floor:</strong> Agent refuses drive roots, user profiles, Windows folder, temp folders, wildcards (*.*, *.exe), and process names without full paths. Each exclusion needs a reason and expires within 90 days.</p>

          <div class="glass-exclusion-type">
            <h5 class="glass-exclusion-type-title">Path exclusions</h5>
            {#each editorSettings.exclusions.paths as exc, i (exc.value)}
              <div class="glass-exclusion-row">
                <Input id={`excl-path-${i}-value`} label="Path" placeholder="Full path (e.g. C:\\App\\)" bind:value={exc.value} maxlength={260} disabled={editingTemplate.is_builtin} />
                <Input id={`excl-path-${i}-reason`} label="Reason" placeholder="Reason (required)" bind:value={exc.reason} maxlength={500} disabled={editingTemplate.is_builtin} />
                <Input id={`excl-path-${i}-expires`} label="Expires" type="date" bind:value={exc.expires} disabled={editingTemplate.is_builtin} />
                <Button variant="secondary" onclick={() => editorSettings.exclusions.paths.splice(i, 1)} disabled={editingTemplate.is_builtin}>Remove</Button>
              </div>
            {/each}
            <Button variant="secondary" onclick={() => editorSettings.exclusions.paths.push({ value: '', reason: '', expires: '' })} disabled={editingTemplate.is_builtin}>Add path</Button>
          </div>

          <div class="glass-exclusion-type">
            <h5 class="glass-exclusion-type-title">Extension exclusions</h5>
            {#each editorSettings.exclusions.extensions as exc, i (exc.value)}
              <div class="glass-exclusion-row">
                <Input id={`excl-ext-${i}-value`} label="Extension" placeholder="Extension (e.g. .log)" bind:value={exc.value} maxlength={50} disabled={editingTemplate.is_builtin} />
                <Input id={`excl-ext-${i}-reason`} label="Reason" placeholder="Reason (required)" bind:value={exc.reason} maxlength={500} disabled={editingTemplate.is_builtin} />
                <Input id={`excl-ext-${i}-expires`} label="Expires" type="date" bind:value={exc.expires} disabled={editingTemplate.is_builtin} />
                <Button variant="secondary" onclick={() => editorSettings.exclusions.extensions.splice(i, 1)} disabled={editingTemplate.is_builtin}>Remove</Button>
              </div>
            {/each}
            <Button variant="secondary" onclick={() => editorSettings.exclusions.extensions.push({ value: '', reason: '', expires: '' })} disabled={editingTemplate.is_builtin}>Add extension</Button>
          </div>

          <div class="glass-exclusion-type">
            <h5 class="glass-exclusion-type-title">Process exclusions</h5>
            {#each editorSettings.exclusions.processes as exc, i (exc.value)}
              <div class="glass-exclusion-row">
                <Input id={`excl-proc-${i}-value`} label="Process path" placeholder="Full process path (e.g. C:\\App\\app.exe)" bind:value={exc.value} maxlength={260} disabled={editingTemplate.is_builtin} />
                <Input id={`excl-proc-${i}-reason`} label="Reason" placeholder="Reason (required)" bind:value={exc.reason} maxlength={500} disabled={editingTemplate.is_builtin} />
                <Input id={`excl-proc-${i}-expires`} label="Expires" type="date" bind:value={exc.expires} disabled={editingTemplate.is_builtin} />
                <Button variant="secondary" onclick={() => editorSettings.exclusions.processes.splice(i, 1)} disabled={editingTemplate.is_builtin}>Remove</Button>
              </div>
            {/each}
            <Button variant="secondary" onclick={() => editorSettings.exclusions.processes.push({ value: '', reason: '', expires: '' })} disabled={editingTemplate.is_builtin}>Add process</Button>
          </div>
        </div>
      {/if}

      <!-- Agent tab -->
      {#if editorTabs === 'agent'}
        <div class="glass-editor-section">
          <h4 class="glass-editor-section-title">Agent Settings</h4>
          <div class="glass-settings-grid">
            <div class="glass-setting-row">
              <label class="glass-setting-label">Tray visible <InfoTip text="Show Ruru tray icon on device." /></label>
              <Toggle id="tray" label="" bind:checked={editorSettings.agent.tray_visible} disabled={editingTemplate.is_builtin} />
            </div>
            <div class="glass-setting-row">
              <label class="glass-setting-label">Who may start scans <InfoTip text="Admin only or all users." /></label>
              <Select id="scan-perms" label="Scan permissions" bind:value={editorSettings.agent.scan_permissions} options={[{value: 'admin_only', label: 'Admin only'}, {value: 'all_users', label: 'All users'}]} disabled={editingTemplate.is_builtin} />
            </div>
            <div class="glass-setting-row">
              <label class="glass-setting-label">Update channel <InfoTip text="Stable or canary (early access)." /></label>
              <Select id="update-channel" label="Update channel" bind:value={editorSettings.agent.update_channel} options={[{value: 'stable', label: 'Stable'}, {value: 'canary', label: 'Canary'}]} disabled={editingTemplate.is_builtin} />
            </div>
          </div>
        </div>
      {/if}

      <!-- Vault extension tab -->
      {#if editorTabs === 'vault'}
        <div class="glass-editor-section">
          <h4 class="glass-editor-section-title">Ruru Vault Browser Extension</h4>
          <p class="glass-muted">
            Deploy the Ruru password vault browser extension to managed devices via Chrome and Edge enterprise policy.
            Requires the Password Vault feature flag to be enabled on the installation.
            Chrome and Edge extension IDs are configured in Settings → Vault browser extension.
          </p>
          <div class="glass-settings-grid">
            <div class="glass-setting-row">
              <label class="glass-setting-label">Manage vault extension deployment <InfoTip text="Enable to let this template control browser extension deployment." /></label>
              <Toggle id="vault-managed" label="" bind:checked={editorSettings.vault.managed} disabled={editingTemplate.is_builtin} />
            </div>
            <div class="glass-setting-row">
              <label class="glass-setting-label">Deploy Ruru browser extension <InfoTip text="When on, the agent writes the extension ID to Chrome and Edge ExtensionInstallForcelist. Off by default." /></label>
              <Toggle id="vault-deploy" label="" bind:checked={editorSettings.vault.deploy_extension} disabled={!editorSettings.vault.managed || editingTemplate.is_builtin} />
            </div>
            {#if editorSettings.vault.chrome_extension_id}
              <div class="glass-setting-row">
                <span class="glass-setting-label">Chrome extension ID</span>
                <code class="glass-setting-value">{editorSettings.vault.chrome_extension_id}</code>
              </div>
            {:else}
              <div class="glass-setting-row">
                <span class="glass-setting-label">Chrome extension ID</span>
                <span class="glass-muted">Not configured in installation settings</span>
              </div>
            {/if}
            {#if editorSettings.vault.edge_extension_id}
              <div class="glass-setting-row">
                <span class="glass-setting-label">Edge extension ID</span>
                <code class="glass-setting-value">{editorSettings.vault.edge_extension_id}</code>
              </div>
            {:else}
              <div class="glass-setting-row">
                <span class="glass-setting-label">Edge extension ID</span>
                <span class="glass-muted">Not configured in installation settings</span>
              </div>
            {/if}
          </div>
        </div>
      {/if}

      <!-- Application control tab -->
      {#if editorTabs === 'app-control'}
        <div class="glass-editor-section">
          <h4 class="glass-editor-section-title">Application Control (WDAC)</h4>
          <p class="glass-muted">Configure Windows Defender Application Control supplemental policies to allow or block applications by publisher, path, or hash. Requires the Application Control feature flag.</p>
          {#if appControlSettings}
            <div class="glass-settings-grid">
              <div class="glass-setting-row">
                <label class="glass-setting-label">Mode <InfoTip text="Off: no enforcement. Audit: logs violations. Enforce: blocks unallowed applications." /></label>
                <Select
                  id="app-control-mode"
                  label="Mode"
                  bind:value={appControlSettings.mode}
                  options={[
                    { value: 'off', label: 'Off' },
                    { value: 'audit', label: 'Audit' },
                    { value: 'enforce', label: 'Enforce' },
                  ]}
                  disabled={editingTemplate.is_builtin}
                />
              </div>
              <div class="glass-setting-row">
                <Input
                  id="app-control-audit-period"
                  label="Audit period (days)"
                  type="number"
                  value={String(appControlSettings.audit_period_days)}
                  min="1"
                  max="30"
                  disabled={editingTemplate.is_builtin}
                />
              </div>
            </div>
            <div class="glass-allow-list-section">
              <h5 class="glass-allow-list-title">Allow list</h5>
              <p class="glass-muted">Applications in this list are allowed to run regardless of policy.</p>
              {#if appControlSettings.allow_list && appControlSettings.allow_list.length > 0}
                <Table
                  columns={[
                    { key: 'type', label: 'Type', sortable: false },
                    { key: 'value', label: 'Value', sortable: false },
                    { key: 'friendly_name', label: 'Friendly name', sortable: false },
                    { key: 'actions', label: 'Actions', sortable: false },
                  ]}
                  rows={appControlSettings.allow_list.map((entry) => ({
                    id: entry.id,
                    type: entry.type,
                    value: entry.value,
                    friendly_name: entry.friendly_name,
                  }))}
                  caption="Application control allow list entries with type, value, friendly name, and actions"
                >
                  {#snippet cell(row, col)}
                    {#if col === 'type'}
                      <Badge tone="info">{row.type}</Badge>
                    {:else if col === 'value'}
                      <code>{row.value}</code>
                    {:else if col === 'actions'}
                      <Button variant="secondary" onclick={() => { /* remove allow list entry */ }} disabled={editingTemplate?.is_builtin ?? false}>Remove</Button>
                    {:else}
                      {row[col] ?? ''}
                    {/if}
                  {/snippet}
                </Table>
              {:else}
                <p class="glass-muted">No allow list entries configured.</p>
              {/if}
              <Button variant="secondary" onclick={() => { /* add allow list entry */ }} disabled={editingTemplate.is_builtin}>Add allow list entry</Button>
            </div>
          {:else}
            <EmptyState title="Application control settings not configured for this template." detail="Enable the Application Control feature flag to configure WDAC supplemental policies." />
          {/if}
        </div>
      {/if}

      <!-- Summary of Changes -->
      <div class="glass-summary-section">
        <h4 class="glass-editor-section-title">Summary of changes</h4>
        {#if getChangeSummary().length > 0}
          <ul class="glass-change-list">
            {#each getChangeSummary() as change (change)}
              <li>{change}</li>
            {/each}
          </ul>
        {:else}
          <p class="glass-muted">No changes yet.</p>
        {/if}
      </div>

      <div class="glass-editor-actions">
        {#if editorError}
          <div class="glass-error-banner" role="alert">{editorError}</div>
        {/if}
        <Button variant="secondary" onclick={closeEditor} disabled={editorSaving || awaitingPasskey}>Cancel</Button>
        {#if !editingTemplate.is_builtin}
          {#if awaitingPasskey && !stepUpProof}
            <Button onclick={preparePasskeyStepUp} loading={editorSaving}>
              {editorSaving ? 'Preparing...' : 'Approve with passkey'}
            </Button>
          {:else if stepUpProof}
            <Button onclick={saveTemplate} loading={editorSaving}>
              {editorSaving ? 'Saving...' : 'Save template'}
            </Button>
          {:else}
            <Button variant="secondary" onclick={preparePasskeyStepUp} disabled={editorSaving}>
              Prepare passkey approval
            </Button>
          {/if}
        {:else}
          <span class="glass-muted">Built-in templates are read-only. Use Copy as custom to create an editable version.</span>
        {/if}
      </div>
    </div>
  </Modal>
{/if}

<style>
  .glass-muted {
    color: var(--glass-text-muted);
    font-size: var(--glass-type-xs);
  }
  .glass-action-row {
    display: flex;
    gap: var(--glass-space-3);
    align-items: center;
    flex-wrap: wrap;
    margin-bottom: var(--glass-space-4);
  }
  .glass-assignment-info {
    padding: var(--glass-space-4);
    border-radius: var(--glass-radius-sm);
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    background: var(--glass-surface-fill);
    backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    -webkit-backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
  }
  .glass-assignment-info p {
    margin: 0 0 var(--glass-space-2);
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

  /* Editor styles */
  .glass-editor-content {
    display: grid;
    gap: var(--glass-space-5);
    max-height: 70vh;
    overflow-y: auto;
  }
  .glass-editor-section {
    display: grid;
    gap: var(--glass-space-4);
  }
  .glass-editor-section-title {
    margin: 0 0 var(--glass-space-2);
    font-size: var(--glass-type-md);
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-primary);
  }
  .glass-settings-grid {
    display: grid;
    gap: var(--glass-space-3);
  }
  .glass-setting-row {
    display: flex;
    align-items: center;
    gap: var(--glass-space-3);
    flex-wrap: wrap;
  }
  .glass-setting-label {
    font-weight: var(--glass-weight-medium);
    font-size: var(--glass-type-base);
    display: flex;
    align-items: center;
    gap: var(--glass-space-1);
    color: var(--glass-text-primary);
    min-width: 0;
    overflow-wrap: anywhere;
  }
  .glass-scan-schedule {
    display: flex;
    gap: var(--glass-space-2);
    flex-wrap: wrap;
  }
  .glass-asr-rules {
    display: grid;
    gap: var(--glass-space-3);
  }
  .glass-asr-rule-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: var(--glass-space-3);
    padding: var(--glass-space-3);
    border-radius: var(--glass-radius-sm);
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    background: var(--glass-surface-fill);
    backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    -webkit-backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    flex-wrap: wrap;
  }
  .glass-asr-rule-info {
    display: grid;
    gap: 2px;
    min-width: 0;
    overflow-wrap: anywhere;
  }
  .glass-asr-guid {
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
  }
  .glass-exclusion-type {
    display: grid;
    gap: var(--glass-space-3);
  }
  .glass-exclusion-type-title {
    margin: var(--glass-space-3) 0 var(--glass-space-2);
    font-size: var(--glass-type-base);
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-primary);
  }
  .glass-exclusion-row {
    display: flex;
    gap: var(--glass-space-2);
    flex-wrap: wrap;
    align-items: center;
  }
  .glass-allow-list-section {
    display: grid;
    gap: var(--glass-space-3);
  }
  .glass-allow-list-title {
    margin: 0 0 var(--glass-space-2);
    font-size: var(--glass-type-base);
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-primary);
  }
  .glass-change-list {
    margin: 0;
    padding-left: var(--glass-space-5);
  }
  .glass-change-list li {
    margin-top: 4px;
    font-size: var(--glass-type-xs);
    color: var(--glass-text-secondary);
  }
  .glass-summary-section {
    padding: var(--glass-space-4);
    border-radius: var(--glass-radius-sm);
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    background: var(--glass-surface-fill);
    backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    -webkit-backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
  }
  .glass-summary-section h4 {
    margin: 0 0 var(--glass-space-2);
  }
  .glass-editor-actions {
    display: flex;
    justify-content: flex-end;
    gap: var(--glass-space-2);
    padding-top: var(--glass-space-4);
    border-top: 1px solid rgba(255, 255, 255, 0.08);
  }
  .glass-error-banner {
    padding: var(--glass-space-3);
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
  .glass-setting-value {
    font-size: var(--glass-type-xs);
    color: var(--glass-text-secondary);
    font-family: monospace;
  }
  .glass-action-buttons {
    display: flex;
    gap: var(--glass-space-2);
  }
  .glass-template-name {
    display: flex;
    align-items: center;
    gap: var(--glass-space-1);
  }
  .glass-lock-icon {
    color: var(--glass-text-muted);
    flex-shrink: 0;
  }
</style>
