<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { SvelteSet } from 'svelte/reactivity';
  import {
    ruruApi,
    SCRIPT_LIMITS,
    type ApiClient,
    type ApiClientSite,
    type ApiDevice,
    type ApiScriptExecution,
    type ApiScriptLibrary,
    type ApiScriptVersion,
    type ScriptType,
  } from '../lib/api';
  import {
    Button,
    Input,
    Select,
    InfoTip,
    Table,
    Badge,
    StatusPill,
    EmptyState,
    PageHeader,
    Modal,
    Textarea,
    Skeleton,
    Card,
    Tabs,
  } from '../lib/ui';

  type TabId = 'scripts' | 'run' | 'executions' | 'form';

  // Output longer than this is shortened in the table and can be shown in full.
  const OUTPUT_PREVIEW_CHARS = 400;

  let activeTab = $state<TabId>('scripts');
  let scripts = $state<ApiScriptLibrary[]>([]);
  let loading = $state(false);
  let errMsg = $state('');
  let noticeMsg = $state('');

  // Create and edit state. selectedScript is null while creating a new script.
  let selectedScript = $state<ApiScriptLibrary | null>(null);
  let versions = $state<ApiScriptVersion[]>([]);
  let loadedBody = $state('');
  let loadingVersions = $state(false);
  let showDeleteConfirm = $state(false);
  let deleting = $state(false);

  let formName = $state('');
  let formDescription = $state('');
  let formScriptType = $state<ScriptType>('powershell');
  let formBody = $state('');
  let formTenantId = $state('');
  let saving = $state(false);
  let formErr = $state('');

  // Run and execution state.
  let clients = $state<ApiClient[]>([]);
  let selectedClientId = $state('');
  let clientDevices = $state<ApiDevice[]>([]);
  let clientSites = $state<ApiClientSite[]>([]);
  let clientScripts = $state<ApiScriptLibrary[]>([]);
  let clientContextErr = $state('');
  let loadingClientContext = $state(false);

  let targetMode = $state<'device' | 'site'>('device');
  let runDeviceId = $state('');
  let runSiteId = $state('');
  let runScriptId = $state('');
  let runScriptVersions = $state<ApiScriptVersion[]>([]);
  let runVersion = $state(0);
  let running = $state(false);
  let runErr = $state('');
  let runNotice = $state('');

  let executions = $state<ApiScriptExecution[]>([]);
  let loadingExecutions = $state(false);
  let executionErr = $state('');
  let expandedOutputs = new SvelteSet<string>();

  const tabs = [
    { id: 'scripts', label: 'Scripts' },
    { id: 'run', label: 'Run' },
    { id: 'executions', label: 'Executions' },
  ];

  onMount(() => {
    void loadScripts();
    void loadClients();
  });

  async function loadScripts(): Promise<void> {
    loading = true;
    errMsg = '';
    try {
      const res = await ruruApi.listScriptLibrary();
      scripts = res.scripts;
    } catch (e) {
      errMsg = e instanceof Error ? e.message : 'Could not load the script library.';
      scripts = [];
    } finally {
      loading = false;
    }
  }

  async function loadClients(): Promise<void> {
    try {
      const res = await ruruApi.listClients();
      clients = res.clients;
      if (!selectedClientId && clients.length > 0) {
        selectedClientId = clients[0]?.id ?? '';
      }
      if (!formTenantId && selectedClientId) {
        formTenantId = selectedClientId;
      }
      if (selectedClientId && (activeTab === 'run' || activeTab === 'executions')) {
        await ensureClientContext();
        if (activeTab === 'executions') {
          await loadExecutions();
        }
      }
    } catch (e) {
      errMsg = e instanceof Error ? e.message : 'Could not load Clients.';
      clients = [];
    }
  }

  function clientName(clientId: string): string {
    return clients.find((c) => c.id === clientId)?.name ?? 'Unknown Client';
  }

  function scriptById(scriptId: string): ApiScriptLibrary | undefined {
    return scripts.find((s) => s.id === scriptId);
  }

  function deviceName(deviceId: string): string {
    return clientDevices.find((d) => d.id === deviceId)?.hostname ?? deviceId;
  }

  function scriptName(scriptId: string): string {
    return scripts.find((s) => s.id === scriptId)?.name
      ?? clientScripts.find((s) => s.id === scriptId)?.name
      ?? 'Deleted script';
  }

  function scriptTypeLabel(type: ScriptType): string {
    return type === 'powershell' ? 'PowerShell' : 'Shell';
  }

  function formatTime(value?: string): string {
    if (!value) return '-';
    return new Date(value).toLocaleString();
  }

  async function handleTabChange(id: string): Promise<void> {
    noticeMsg = '';
    if (id === 'form') return;
    activeTab = id as TabId;
    if (id === 'run' || id === 'executions') {
      await ensureClientContext();
    }
    if (id === 'executions') {
      await loadExecutions();
    }
  }

  function openCreate(): void {
    selectedScript = null;
    versions = [];
    loadedBody = '';
    formName = '';
    formDescription = '';
    formScriptType = 'powershell';
    formBody = '';
    formTenantId = selectedClientId || clients[0]?.id || '';
    formErr = '';
    noticeMsg = '';
    activeTab = 'form';
  }

  async function openEdit(script: ApiScriptLibrary): Promise<void> {
    if (script.is_builtin) return;
    selectedScript = script;
    versions = [];
    loadedBody = '';
    formName = script.name;
    formDescription = script.description;
    formScriptType = script.script_type;
    formBody = '';
    formTenantId = script.tenant_id;
    formErr = '';
    noticeMsg = '';
    activeTab = 'form';
    loadingVersions = true;
    try {
      const res = await ruruApi.listScriptVersions(script.id);
      versions = res.versions;
      const latest = res.versions[0];
      loadedBody = latest?.content ?? '';
      formBody = loadedBody;
    } catch (e) {
      formErr = e instanceof Error ? e.message : 'Could not load the script body.';
    } finally {
      loadingVersions = false;
    }
  }

  function validateForm(): string {
    const name = formName.trim();
    const description = formDescription.trim();
    const body = formBody.trim();
    if (!name) return 'Enter a name for the script.';
    if (name.length > SCRIPT_LIMITS.name) {
      return `Name must be ${SCRIPT_LIMITS.name} characters or fewer.`;
    }
    if (description.length > SCRIPT_LIMITS.description) {
      return `Description must be ${SCRIPT_LIMITS.description} characters or fewer.`;
    }
    if (!selectedScript && !formTenantId) return 'Choose which Client owns this script.';
    if (!body) return 'Enter the script body.';
    if (body.length > SCRIPT_LIMITS.content) {
      return `Script body must be ${SCRIPT_LIMITS.content} characters or fewer.`;
    }
    return '';
  }

  async function handleSave(): Promise<void> {
    formErr = validateForm();
    if (formErr) return;
    saving = true;
    const name = formName.trim();
    const description = formDescription.trim();
    const body = formBody.trim();
    try {
      if (!selectedScript) {
        let created: ApiScriptLibrary;
        try {
          created = await ruruApi.createScriptLibrary({
            name,
            description,
            script_type: formScriptType,
            tenant_id: formTenantId,
          });
        } catch (e) {
          formErr = e instanceof Error ? e.message : 'Could not create the script.';
          return;
        }
        try {
          await ruruApi.createScriptVersion(created.id, { content: body });
        } catch (e) {
          const reason = e instanceof Error ? e.message : 'unknown error';
          // Keep the new script in edit mode so the user can retry saving the body.
          selectedScript = created;
          loadedBody = '';
          await loadScripts();
          formErr = `The script was saved without a body: ${reason}`;
          return;
        }
        await loadScripts();
        selectedScript = null;
        activeTab = 'scripts';
        noticeMsg = `Created ${name}.`;
        return;
      }

      const script = selectedScript;
      let nameOrDescriptionChanged = false;
      const patch: { name?: string; description?: string } = {};
      if (name !== script.name) {
        patch.name = name;
        nameOrDescriptionChanged = true;
      }
      if (description !== script.description && description.length > 0) {
        patch.description = description;
        nameOrDescriptionChanged = true;
      }
      let bodyChanged = false;
      if (body !== loadedBody.trim()) {
        bodyChanged = true;
      }
      if (!nameOrDescriptionChanged && !bodyChanged) {
        activeTab = 'scripts';
        return;
      }
      if (nameOrDescriptionChanged) {
        await ruruApi.updateScriptLibrary(script.id, patch);
      }
      if (bodyChanged) {
        await ruruApi.createScriptVersion(script.id, { content: body });
      }
      await loadScripts();
      selectedScript = null;
      activeTab = 'scripts';
      noticeMsg = `Saved changes to ${name}.`;
    } catch (e) {
      formErr = e instanceof Error ? e.message : 'Could not save the script.';
    } finally {
      saving = false;
    }
  }

  async function handleDelete(): Promise<void> {
    if (!selectedScript || selectedScript.is_builtin) return;
    deleting = true;
    errMsg = '';
    try {
      await ruruApi.deleteScriptLibrary(selectedScript.id);
      showDeleteConfirm = false;
      const removedName = selectedScript.name;
      selectedScript = null;
      await loadScripts();
      noticeMsg = `Deleted ${removedName}.`;
    } catch (e) {
      errMsg = e instanceof Error ? e.message : 'Could not delete the script.';
    } finally {
      deleting = false;
    }
  }

  async function ensureClientContext(): Promise<void> {
    if (!selectedClientId) return;
    loadingClientContext = true;
    clientContextErr = '';
    try {
      const [devRes, siteRes, scriptRes] = await Promise.all([
        ruruApi.listDevices(selectedClientId),
        ruruApi.listClientSites(selectedClientId),
        ruruApi.listClientScriptLibrary(selectedClientId),
      ]);
      clientDevices = devRes.devices;
      clientSites = siteRes.sites;
      clientScripts = scriptRes.scripts;
      if (!runScriptId && clientScripts.length > 0) {
        await selectRunScript(clientScripts[0]?.id ?? '');
      }
      if (!runDeviceId && clientDevices.length > 0) {
        runDeviceId = clientDevices[0]?.id ?? '';
      }
      if (!runSiteId && clientSites.length > 0) {
        runSiteId = clientSites[0]?.id ?? '';
      }
    } catch (e) {
      clientContextErr = e instanceof Error ? e.message : 'Could not load devices for your Company.';
    } finally {
      loadingClientContext = false;
    }
  }

  async function handleClientChange(): Promise<void> {
    runDeviceId = '';
    runSiteId = '';
    runScriptId = '';
    runScriptVersions = [];
    runVersion = 0;
    runErrorClear();
    await ensureClientContext();
    if (activeTab === 'executions') {
      await loadExecutions();
    }
  }

  function runErrorClear(): void {
    runErr = '';
    runNotice = '';
  }

  async function selectRunScript(scriptId: string): Promise<void> {
    runScriptId = scriptId;
    runScriptVersions = [];
    runVersion = 0;
    if (!scriptId) return;
    try {
      const res = await ruruApi.listScriptVersions(scriptId);
      runScriptVersions = res.versions;
      runVersion = res.versions[0]?.version ?? 0;
    } catch (e) {
      runErr = e instanceof Error ? e.message : 'Could not load script versions.';
    }
  }

  async function startRun(script: ApiScriptLibrary): Promise<void> {
    noticeMsg = '';
    if (script.tenant_id) {
      selectedClientId = script.tenant_id;
      runDeviceId = '';
      runSiteId = '';
      await ensureClientContext();
    } else {
      await ensureClientContext();
    }
    await selectRunScript(script.id);
    activeTab = 'run';
  }

  const targetDeviceIds = $derived.by(() => {
    if (targetMode === 'device') {
      return runDeviceId ? [runDeviceId] : [];
    }
    if (!runSiteId) return [];
    return clientDevices.filter((d) => d.site_id === runSiteId).map((d) => d.id);
  });

  const targetSummary = $derived.by(() => {
    const count = targetDeviceIds.length;
    if (count === 0) return 'No devices selected yet.';
    return `${count} device${count === 1 ? '' : 's'} selected.`;
  });

  async function handleRun(): Promise<void> {
    runErr = '';
    runNotice = '';
    if (!selectedClientId) {
      runErr = 'Choose a Company first.';
      return;
    }
    if (targetDeviceIds.length === 0) {
      runErr = 'Choose a device or a site with devices.';
      return;
    }
    if (!runScriptId) {
      runErr = 'Choose a script.';
      return;
    }
    if (runVersion < 1) {
      runErr = 'Choose a script version.';
      return;
    }
    running = true;
    try {
      const created = await ruruApi.createScriptRunCommand(selectedClientId, {
        targets: targetDeviceIds,
        script_id: runScriptId,
        version: runVersion,
        params: {},
        ttl_seconds: 600,
      });
      runNotice = `Script run sent to ${targetDeviceIds.length} device${targetDeviceIds.length === 1 ? '' : 's'}.`;
      if (created.command.status === 'pending_signatures') {
        runNotice = `Signed 1 of ${created.command.required_signatures}. Script runs need ${created.command.required_signatures} different passkeys. Sign again with a second passkey or ask another admin to sign this command.`;
      }
      await loadExecutions();
    } catch (e) {
      runErr = e instanceof Error ? e.message : 'Could not start the script run.';
    } finally {
      running = false;
    }
  }

  async function loadExecutions(): Promise<void> {
    if (!selectedClientId) {
      executions = [];
      return;
    }
    loadingExecutions = true;
    executionErr = '';
    try {
      const res = await ruruApi.listScriptExecutions(selectedClientId);
      executions = res.executions;
    } catch (e) {
      executionErr = e instanceof Error ? e.message : 'Could not load script executions.';
      executions = [];
    } finally {
      loadingExecutions = false;
    }
  }

  function outputText(execution: ApiScriptExecution): string {
    const parts: string[] = [];
    if (execution.stdout) parts.push(execution.stdout);
    if (execution.stderr) parts.push(`[stderr]\n${execution.stderr}`);
    if (parts.length === 0) return 'No output.';
    return parts.join('\n');
  }

  function outputIsLong(execution: ApiScriptExecution): boolean {
    return outputText(execution).length > OUTPUT_PREVIEW_CHARS;
  }

  function visibleOutput(execution: ApiScriptExecution): string {
    const full = outputText(execution);
    if (expandedOutputs.has(execution.id) || full.length <= OUTPUT_PREVIEW_CHARS) {
      return full;
    }
    return `${full.slice(0, OUTPUT_PREVIEW_CHARS)}...`;
  }

  function toggleOutput(executionId: string): void {
    if (expandedOutputs.has(executionId)) {
      expandedOutputs.delete(executionId);
    } else {
      expandedOutputs.add(executionId);
    }
  }

  const clientOptions = $derived(
    clients.map((c) => ({ value: c.id, label: c.name }))
  );

  const scriptColumns = [
    { key: 'name', label: 'Name' },
    { key: 'type', label: 'Type' },
    { key: 'client', label: 'Client' },
    { key: 'description', label: 'Description' },
    { key: 'created', label: 'Created', nowrap: true },
    { key: 'actions', label: 'Actions' },
  ];

  const scriptRows = $derived(
    scripts.map((s) => ({
      id: s.id,
      name: s.name,
      type: scriptTypeLabel(s.script_type),
      client: clientName(s.tenant_id),
      description: s.description || 'No description',
      created: formatTime(s.created_at),
      is_builtin: s.is_builtin,
      actions: '',
    }))
  );

  const deviceOptions = $derived(
    clientDevices.map((d) => ({
      value: d.id,
      label: `${d.hostname}${d.online ? '' : ' (offline)'}`,
    }))
  );

  const siteOptions = $derived(
    clientSites.map((site) => ({
      value: site.id,
      label: `${site.name} (${site.device_count} device${site.device_count === 1 ? '' : 's'})`,
    }))
  );

  const runScriptOptions = $derived(
    clientScripts.map((s) => ({
      value: s.id,
      label: `${s.name} (${scriptTypeLabel(s.script_type)})`,
    }))
  );

  const runVersionOptions = $derived(
    runScriptVersions.map((v) => ({
      value: String(v.version),
      label: `Version ${v.version}`,
    }))
  );

  const executionColumns = [
    { key: 'script', label: 'Script' },
    { key: 'version', label: 'Version' },
    { key: 'device', label: 'Device' },
    { key: 'status', label: 'Status', nowrap: true },
    { key: 'exitCode', label: 'Exit code' },
    { key: 'output', label: 'Output' },
  ];

  const executionRows = $derived(
    executions.map((e) => ({
      id: e.id,
      script: scriptName(e.script_id),
      version: e.script_version,
      device: deviceName(e.device_id),
      status: e.status,
      exitCode: e.exit_code ?? '-',
      output: '',
      outputFull: visibleOutput(e),
      outputLong: outputIsLong(e),
      outputExpanded: expandedOutputs.has(e.id),
    }))
  );
</script>

<PageHeader
  title="Script library"
  detail="Create scripts, run them on devices with passkey approval, and review the results."
  help={{
    title: 'Script library',
    what: 'Manage PowerShell and shell scripts that can run on managed devices.',
    how: 'Each script is saved under a Client and keeps every version. Running a script needs passkey approval before the server sends the signed command to the devices.',
    tasks: [
      'Create a script: choose Add script, pick your Company, enter the script and its body, then save.',
      'Change a script: select Edit on a custom script. A new body is saved as a new version.',
      'Run a script: open Run, pick your Company, a device or a site, the script and version, then choose Run script and approve with your passkey.',
      'See results: open Executions to check status, exit code and output.',
    ],
    learnMore: { label: 'Full guide in repository', href: 'docs/design/UX-STANDARD.md' },
  }}
>
  {#snippet actions()}
    {#if activeTab !== 'form'}
      <Button variant="primary" onclick={openCreate}>Add script</Button>
    {/if}
  {/snippet}
</PageHeader>

{#if errMsg}
  <div class="glass-notice glass-notice--warning" role="alert">{errMsg}</div>
{/if}
{#if noticeMsg}
  <div class="glass-notice glass-notice--success" role="status">{noticeMsg}</div>
{/if}

{#if activeTab === 'form'}
  <Card heading={selectedScript ? `Edit script: ${selectedScript.name}` : 'New script'}>
    <div class="glass-action-row">
      <Button variant="secondary" onclick={() => { selectedScript = null; activeTab = 'scripts'; }}>Back</Button>
    </div>
    {#if loadingVersions}
      <Skeleton lines={6} label="Loading script body" />
    {:else}
      <form onsubmit={(e) => { e.preventDefault(); void handleSave(); }}>
        {#if !selectedScript}
          <Select
            id="script-client"
            label="Client"
            required
            options={clientOptions}
            bind:value={formTenantId}
            tip="Choose which Client owns this script. Only devices in that Client can run it."
            help="Scripts belong to one Client."
          />
        {/if}
        <Input
          id="script-name"
          label="Name"
          required
          bind:value={formName}
          placeholder="Clear temporary files"
          maxlength={SCRIPT_LIMITS.name}
          tip="A short name that tells the team what the script does."
          help={`Up to ${SCRIPT_LIMITS.name} characters.`}
        />
        <Textarea
          id="script-description"
          label="Description"
          bind:value={formDescription}
          placeholder="Removes temporary files from the user temp folder."
          rows={2}
          maxlength={SCRIPT_LIMITS.description}
          tip="Explain what the script changes and when it is safe to run."
          help={`Optional. Up to ${SCRIPT_LIMITS.description} characters.`}
        />
        {#if selectedScript}
          <div class="glass-field script-type-readonly">
            <span class="glass-field__label">
              <span id="script-type-label">Script type</span>
              <InfoTip text="The script type stays the same after creation so existing devices keep working." />
            </span>
            <Badge tone="info">{scriptTypeLabel(formScriptType)}</Badge>
          </div>
        {:else}
          <Select
            id="script-type"
            label="Script type"
            required
            options={[
              { value: 'powershell', label: 'PowerShell' },
              { value: 'bash', label: 'Shell' },
            ]}
            bind:value={formScriptType}
            tip="PowerShell runs on Windows. Shell runs on Linux devices."
            help="Choose the language that matches the target devices."
          />
        {/if}
        <Textarea
          id="script-body"
          label="Script body"
          required
          bind:value={formBody}
          placeholder="Get-ChildItem $env:TEMP | Remove-Item -Recurse -Force"
          rows={10}
          maxlength={SCRIPT_LIMITS.content}
          tip="The exact commands the agent runs on the device. Every change is saved as a new version."
          help={`Up to ${SCRIPT_LIMITS.content} characters.${selectedScript && loadedBody ? ` Current saved version: ${versions[0]?.version ?? '-'}.` : ''}`}
        />
        {#if formErr}
          <div class="glass-notice glass-notice--warning" role="alert">{formErr}</div>
        {/if}
        <div class="glass-action-row script-form-actions">
          <Button type="submit" variant="primary" loading={saving} disabled={saving}>
            {saving ? 'Saving...' : selectedScript ? 'Save changes' : 'Create script'}
          </Button>
          <Button type="button" variant="secondary" onclick={() => { selectedScript = null; activeTab = 'scripts'; }}>
            Cancel
          </Button>
        </div>
      </form>
    {/if}
  </Card>
{:else}
  <Tabs {tabs} active={activeTab} onchange={(id) => void handleTabChange(id)} />

  {#if activeTab === 'scripts'}
    <Card>
      {#if loading}
        <Skeleton lines={6} label="Loading script library" />
      {:else if scripts.length === 0}
        <EmptyState
          title="No scripts yet"
          detail="Create your first PowerShell or shell script to run on managed devices."
        >
          {#snippet action()}
            <Button variant="primary" onclick={openCreate}>Add script</Button>
          {/snippet}
        </EmptyState>
      {:else}
        <Table columns={scriptColumns} rows={scriptRows} caption="Saved scripts">
          {#snippet cell(row, col)}
            {#if col === 'name'}
              <strong>{row.name}</strong>
              {#if row.is_builtin}
                <Badge tone="info">Built in</Badge>
              {/if}
            {:else if col === 'type'}
              <Badge tone={row.type === 'PowerShell' ? 'protected' : 'info'}>{row.type}</Badge>
            {:else if col === 'actions'}
              <div class="glass-action-row">
                <Button variant="secondary" size="sm" onclick={() => {
                  const script = scriptById(String(row.id));
                  if (script) void startRun(script);
                }}>Run</Button>
                {#if !row.is_builtin}
                  <Button variant="secondary" size="sm" onclick={() => {
                    const script = scriptById(String(row.id));
                    if (script) void openEdit(script);
                  }}>Edit</Button>
                  <Button variant="danger" size="sm" onclick={() => {
                    const script = scriptById(String(row.id));
                    if (script) { selectedScript = script; showDeleteConfirm = true; }
                  }}>Delete</Button>
                {/if}
              </div>
            {:else}
              {row[col] ?? ''}
            {/if}
          {/snippet}
        </Table>
      {/if}
    </Card>
  {:else if activeTab === 'run'}
    <Card heading="Run a script" subheading="Choose where the script runs, then approve the passkey prompt.">
      {#if clients.length === 0}
        <EmptyState title="No Clients yet" detail="Add a Client before running scripts." />
      {:else}
        <Select
          id="run-client"
          label="Client"
          required
          options={clientOptions}
          bind:value={selectedClientId}
          onchange={() => void handleClientChange()}
          tip="The Client whose devices will receive the script."
          help="Changing your Company reloads its devices, sites and scripts."
        />
        {#if clientContextErr}
          <div class="glass-notice glass-notice--warning" role="alert">{clientContextErr}</div>
        {/if}
        {#if loadingClientContext}
          <Skeleton lines={4} label="Loading Client devices" />
        {:else}
          <Select
            id="run-target-mode"
            label="Target"
            required
            options={[
              { value: 'device', label: 'One device' },
              { value: 'site', label: 'All devices at a site' },
            ]}
            bind:value={targetMode}
            tip="Pick one device, or every device in a site. A site is a group of devices for one location."
            help="Use a site when the script should run on every device at that location."
          />
          {#if targetMode === 'device'}
            <Select
              id="run-device"
              label="Device"
              required
              options={deviceOptions}
              bind:value={runDeviceId}
              tip="The device that will run the script."
              help={deviceOptions.length === 0 ? 'This Client has no devices.' : 'Only a device that is online can run the script.'}
            />
          {:else}
            <Select
              id="run-site"
              label="Site group"
              required
              options={siteOptions}
              bind:value={runSiteId}
              tip="Every device at the chosen site will run the script."
              help={siteOptions.length === 0 ? 'This Client has no sites yet.' : targetSummary}
            />
          {/if}
          <p class="glass-text-secondary script-target-summary">{targetSummary}</p>
          <Select
            id="run-script"
            label="Script"
            required
            options={runScriptOptions}
            value={runScriptId}
            onchange={(e) => void selectRunScript((e.currentTarget as HTMLSelectElement).value)}
            tip="The saved script to run. The script must belong to your Company."
            help={runScriptOptions.length === 0 ? 'This Client has no scripts yet.' : 'Pick a script from your Company.'}
          />
          <Select
            id="run-version"
            label="Version"
            required
            options={runVersionOptions}
            value={String(runVersion)}
            onchange={(e) => { runVersion = Number((e.currentTarget as HTMLSelectElement).value); }}
            tip="Every saved body is a version. Run the version the team has reviewed."
            help={runVersionOptions.length === 0 ? 'This script has no saved version yet. Edit it and save a body first.' : 'New versions are added when the body changes.'}
          />
          {#if runErr}
            <div class="glass-notice glass-notice--warning" role="alert">{runErr}</div>
          {/if}
          {#if runNotice}
            <div class="glass-notice glass-notice--success" role="status">{runNotice}</div>
          {/if}
          <p class="glass-text-secondary">This script runs after you approve with your passkey.</p>
          <div class="glass-action-row script-form-actions">
            <Button
              variant="primary"
              loading={running}
              disabled={running || loadingClientContext || targetDeviceIds.length === 0 || !runScriptId || runVersion < 1}
              onclick={() => void handleRun()}
            >
              Run script
            </Button>
          </div>
        {/if}
      {/if}
    </Card>
  {:else if activeTab === 'executions'}
    <Card heading="Script executions" subheading="Status, exit code and output for recent runs.">
      <div class="script-execution-controls">
        <Select
          id="executions-client"
          label="Client"
          required
          options={clientOptions}
          bind:value={selectedClientId}
          onchange={() => void handleClientChange()}
          tip="The Client whose script runs you want to review."
          help="Runs are listed newest first."
        />
        <Button variant="secondary" onclick={() => void loadExecutions()} loading={loadingExecutions}>
          Refresh
        </Button>
      </div>
      {#if executionErr}
        <div class="glass-notice glass-notice--warning" role="alert">{executionErr}</div>
      {/if}
      {#if loadingExecutions}
        <Skeleton lines={6} label="Loading script executions" />
      {:else if executionRows.length === 0}
        <EmptyState
          title="No script runs yet"
          detail="Run a script on a device or site and its result will appear here."
        >
          {#snippet action()}
            <Button variant="primary" onclick={() => void handleTabChange('run')}>Go to Run</Button>
          {/snippet}
        </EmptyState>
      {:else}
        <Table columns={executionColumns} rows={executionRows} caption="Script executions with status, exit code and output">
          {#snippet cell(row, col)}
            {#if col === 'status'}
              <StatusPill tone={
                row.status === 'executed' ? 'protected'
                  : row.status === 'failed' || row.status === 'refused' || row.status === 'timeout' ? 'danger'
                  : 'warning'
              }>{row.status}</StatusPill>
            {:else if col === 'output'}
              <pre class="script-output">{row.outputFull}</pre>
              {#if row.outputLong}
                <Button variant="ghost" size="sm" onclick={() => toggleOutput(String(row.id))}>
                  {row.outputExpanded ? 'Show less' : 'Show more'}
                </Button>
              {/if}
            {:else if col === 'exitCode'}
              {row.exitCode}
            {:else}
              {row[col] ?? ''}
            {/if}
          {/snippet}
        </Table>
      {/if}
    </Card>
  {/if}
{/if}

{#if showDeleteConfirm && selectedScript}
  <Modal open={showDeleteConfirm} title="Delete script" onclose={() => { showDeleteConfirm = false; }}>
    <p>Delete {selectedScript.name} and all of its versions? Devices will no longer be able to run it.</p>
    <div class="glass-action-row script-form-actions">
      <Button variant="danger" loading={deleting} disabled={deleting} onclick={() => void handleDelete()}>Delete</Button>
      <Button variant="secondary" onclick={() => { showDeleteConfirm = false; }}>Cancel</Button>
    </div>
  </Modal>
{/if}

<style>
  .glass-notice {
    padding: var(--glass-space-3) var(--glass-space-4);
    border-radius: var(--glass-radius-sm);
    font-size: var(--glass-type-sm);
    line-height: 1.5;
    margin-bottom: var(--glass-space-4);
  }
  .script-form-actions {
    margin-top: var(--glass-space-4);
  }
  .script-target-summary {
    margin: var(--glass-space-2) 0 var(--glass-space-3);
  }
  .script-execution-controls {
    display: flex;
    gap: var(--glass-space-3);
    align-items: end;
    flex-wrap: wrap;
    margin-bottom: var(--glass-space-4);
  }
  .script-output {
    margin: 0;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    font-size: var(--glass-type-xs);
    max-height: 160px;
    overflow: auto;
  }
  .script-type-readonly {
    margin-bottom: var(--glass-space-3);
  }
</style>
