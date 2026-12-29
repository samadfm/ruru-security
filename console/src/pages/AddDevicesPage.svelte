<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import {
    performPasskeyStepUp,
    ruruApi,
    type ApiClient,
    type ApiEnrollmentToken,
    type ApiInstallCodeResponse,
  } from '../lib/api';
  import { Button, Card, InfoTip, PageHeader, Skeleton, Table, Badge, Toggle, Input, Select, StatusPill } from '../lib/ui';
  import help from '../lib/help/add-devices';

  interface Props {
    clients: ApiClient[];
    initialClientId: string;
    detectedAgentAddresses: string[];
    storedServerAddresses: string[];
    onBack: () => void;
  }

  let {
    clients,
    initialClientId,
    detectedAgentAddresses,
    storedServerAddresses,
    onBack,
  }: Props = $props();

  let selectedClientId = $state('');
  let label = $state('Office Windows laptops');
  let maxUses = $state('10');
  let windowsTTLHours = $state<'1' | '24' | '168'>('24');
  let requireApproval = $state(false);
  let customServerInput = $state('');
  let selectedAddresses = $state<string[]>([]);
  let addrInitialized = $state(false);
  let busy = $state(false);
  let errMsg = $state('');
  let copiedKind = $state('');
  let installCode = $state<ApiInstallCodeResponse | null>(null);
  let selectedOS = $state<'windows' | 'linux'>('windows');
  let tokens = $state<ApiEnrollmentToken[]>([]);
  let loadingTokens = $state(false);
  let revokingId = $state('');

  function isLoopbackAddress(raw: string): boolean {
    try {
      const parsed = new URL(raw.includes('://') ? raw : `https://${raw}`);
      const h = parsed.hostname.toLowerCase();
      return h === 'localhost' || h === '127.0.0.1' || h === '::1' || h === '[::1]';
    } catch {
      return raw.toLowerCase().includes('localhost') || raw.includes('127.0.0.1');
    }
  }

  const candidateAddresses = $derived.by(() => {
    const merged: string[] = [];
    const seen: Record<string, boolean> = {};
    for (const raw of [...detectedAgentAddresses, ...storedServerAddresses]) {
      const trimmed = raw.trim();
      if (!trimmed) continue;
      const key = trimmed.toLowerCase();
      if (!seen[key]) {
        seen[key] = true;
        merged.push(trimmed);
      }
    }
    return merged;
  });

  $effect(() => {
    if (!addrInitialized && candidateAddresses.length > 0) {
      const nonLoopback = candidateAddresses.filter((u) => !isLoopbackAddress(u));
      const fallback = candidateAddresses[0];
      selectedAddresses = nonLoopback.length > 0 ? [...nonLoopback] : fallback ? [fallback] : [];
      addrInitialized = true;
    }
  });

  const effectiveClientId = $derived(selectedClientId || initialClientId || clients[0]?.id || '');

  async function loadTokens(cid: string): Promise<void> {
    if (!cid) {
      tokens = [];
      return;
    }
    loadingTokens = true;
    try {
      const res = await ruruApi.listTokens(cid);
      tokens = res.tokens ?? [];
    } catch {
      tokens = [];
    } finally {
      loadingTokens = false;
    }
  }

  $effect(() => {
    void loadTokens(effectiveClientId);
  });

  const effectiveServers = $derived.by(() => {
    const out = [...selectedAddresses];
    const extras = customServerInput
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
    for (const ext of extras) {
      const normalized = ext.includes('://') ? ext : `https://${ext}`;
      if (!out.some((existing) => existing.toLowerCase() === normalized.toLowerCase())) {
        out.push(normalized);
      }
    }
    return out;
  });

  const anySelectedLoopback = $derived(effectiveServers.some((u) => isLoopbackAddress(u)));
  const onlySelectedLoopback = $derived(
    effectiveServers.length > 0 && effectiveServers.every((u) => isLoopbackAddress(u))
  );

  function toggleAddress(addr: string, checked: boolean): void {
    if (checked) {
      if (!selectedAddresses.includes(addr)) {
        selectedAddresses = [...selectedAddresses, addr];
      }
    } else {
      selectedAddresses = selectedAddresses.filter((item) => item !== addr);
    }
  }

  function tokenStatus(tok: ApiEnrollmentToken): { text: string; tone: 'protected' | 'warning' | 'muted' | 'danger' } {
    if (tok.revoked) return { text: 'Revoked', tone: 'danger' };
    if (new Date(tok.expires_at).getTime() <= Date.now()) {
      return { text: 'Expired', tone: 'muted' };
    }
    if (tok.remaining_uses <= 0) return { text: 'Exhausted', tone: 'muted' };
    return { text: 'Active', tone: 'protected' };
  }

  async function copyCommand(text: string, kind: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(text);
      copiedKind = kind;
      window.setTimeout(() => {
        if (copiedKind === kind) copiedKind = '';
      }, 2500);
    } catch {
      copiedKind = '';
    }
  }

  function formatExpiryDate(iso: string): string {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString();
  }

  async function handleGenerate(e?: Event): Promise<void> {
    if (e) e.preventDefault();
    if (!effectiveClientId) return;
    if (effectiveServers.length === 0) {
      errMsg = 'Select or enter at least 1 HTTPS Server address for the installer.';
      return;
    }
    errMsg = '';
    busy = true;
    try {
      const ttlHours = selectedOS === 'linux' ? 1 : parseInt(windowsTTLHours, 10);
      const cleanLabel = label.trim() || (selectedOS === 'linux' ? 'Linux short code' : 'Windows installer');
      const maxUsesNum = parseInt(maxUses, 10);
      // Must match Go stepUpTokenCreateV1 after canonicalTokenTarget.
      const stepUpPayload = {
        client_id: effectiveClientId.trim(),
        label: cleanLabel,
        max_uses: maxUsesNum,
        ttl_hours: ttlHours,
        require_approval: requireApproval,
        servers: effectiveServers.map((server) => server.trim()).filter(Boolean).sort(),
      };
      const stepup = await performPasskeyStepUp('token.create', stepUpPayload);
      installCode = await ruruApi.createInstallCode(
        effectiveClientId,
        selectedOS,
        cleanLabel,
        maxUsesNum,
        ttlHours,
        requireApproval,
        stepup,
        effectiveServers
      );
      await loadTokens(effectiveClientId);
    } catch (err) {
      errMsg = err instanceof Error ? err.message : 'Failed to create installer.';
    } finally {
      busy = false;
    }
  }

  async function handleRevokeToken(tokenId: string): Promise<void> {
    if (!effectiveClientId) return;
    revokingId = tokenId;
    errMsg = '';
    try {
      await ruruApi.revokeToken(effectiveClientId, tokenId);
      await loadTokens(effectiveClientId);
    } catch (err) {
      errMsg = err instanceof Error ? err.message : 'Failed to revoke enrollment token.';
    } finally {
      revokingId = '';
    }
  }

  // Suppress unused warning - called via data-action in Table cell HTML
  void handleRevokeToken;

  function mintFreshFromToken(tok: ApiEnrollmentToken): void {
    label = tok.label || 'Installer bundle';
    maxUses = String(Math.max(1, tok.remaining_uses > 0 ? tok.remaining_uses : tok.max_uses));
    requireApproval = tok.require_approval;
    void handleGenerate();
  }

  // Suppress unused warning - called via data-action in Table cell HTML
  void mintFreshFromToken;
</script>

<PageHeader title="Add devices" detail="Prepare one installer for the computers in a Client." {help} />
<div class="glass-action-row"><Button variant="secondary" onclick={onBack}>Back</Button></div>

<Card heading="Add computers in 3 steps">
  <ol style="margin: 0; padding-left: var(--glass-space-5); line-height: 1.8;">
    <li>Choose your Company whose PCs you want to add.</li>
    <li>Choose Windows or Linux and set how many computers can use the installer.</li>
    <li>Click Prepare Windows installer or Create Linux install command.</li>
    <li>Run the installer on each computer as administrator.</li>
  </ol>
  <p style="margin-top: var(--glass-space-3); color: var(--glass-text-secondary);">One command works for up to the Maximum devices number. For 10 PCs, create 1 command, not 10.</p>
  <p style="margin-top: var(--glass-space-2); color: var(--glass-text-secondary);">The command connects each PC to this Server and asks it to join the selected Client.</p>

  {#if errMsg}
    <div class="glass-notice glass-notice--warning" role="alert" style="margin-top: var(--glass-space-3);">{errMsg}</div>
  {/if}

  {#if onlySelectedLoopback}
    <div class="glass-notice glass-notice--danger" role="alert" style="margin-top: var(--glass-space-3);">
      <strong>Only works on this server PC:</strong> Every selected address points to
      <code>localhost</code> or <code>127.0.0.1</code>. Enrollment will work on this Server PC only;
      other laptops on your office network will fail to connect unless you select a LAN IP or
      reachable hostname.
    </div>
  {:else if anySelectedLoopback}
    <div class="glass-notice glass-notice--warning" role="status" style="margin-top: var(--glass-space-3);">
      <strong>Only works on this server PC:</strong> Remote laptops will connect via the LAN IP or
      hostname listed first. Keep loopback unchecked unless this installer will also run on the
      Server PC itself.
    </div>
  {/if}

  <form onsubmit={handleGenerate}>
    <div class="glass-form-grid">
      <div class="glass-field">
        <span class="glass-field__label">
          <label for="inst-client">Target Company</label>
          <InfoTip text="The computers using this installer or command will be enrolled under your Company." />
        </span>
        <select
          id="inst-client"
          class="glass-select"
          value={effectiveClientId}
          onchange={(e) => {
            selectedClientId = (e.currentTarget as HTMLSelectElement).value;
            installCode = null;
          }}
        >
          {#each clients as c (c.id)}
            <option value={c.id}>{c.name}</option>
          {/each}
        </select>
      </div>
      <Input
        id="inst-label"
        label="Token label"
        required
        bind:value={label}
        help="A descriptive label for this enrollment token."
      />
      <Input
        id="inst-max"
        label="Maximum devices"
        type="number"
        min="1"
        max="500"
        bind:value={maxUses}
        help="The maximum number of computers that can use this enrollment token."
      />
      {#if selectedOS === 'windows'}
        <Select
          id="inst-ttl"
          label="Installer expiry"
          options={[
            { value: '1', label: '1 hour' },
            { value: '24', label: '24 hours' },
            { value: '168', label: '7 days' },
          ]}
          bind:value={windowsTTLHours}
          help="How long the Windows installer token remains valid."
        />
      {/if}
    </div>

    <fieldset class="glass-fieldset" style="margin-top: var(--glass-space-4);" aria-label="Computer type">
      <legend>Computer type</legend>
      <div class="glass-action-row">
        <Button
          variant="secondary"
          class="glass-os-choice"
          ariaPressed={selectedOS === 'windows'}
          onclick={() => { selectedOS = 'windows'; installCode = null; }}
        >Windows PC</Button>
        <Button
          variant="secondary"
          class="glass-os-choice"
          ariaPressed={selectedOS === 'linux'}
          onclick={() => { selectedOS = 'linux'; installCode = null; }}
        >Linux PC</Button>
      </div>
    </fieldset>

    <details class="glass-details" style="margin-top: var(--glass-space-4);">
      <summary>Advanced settings</summary>

      <div class="glass-field" style="margin-top: var(--glass-space-4);">
        <span class="glass-field__label">
          <span id="server-addresses-label">Server addresses</span>
        </span>
        <div class="glass-text-muted" style="grid-column: 1 / -1;">Change these only if the PCs connect from another network. Non-loopback LAN IPs and hostnames are selected by default.</div>
        {#if candidateAddresses.length > 0}
          <div class="glass-checkbox-list" aria-labelledby="server-addresses-label" style="grid-column: 1 / -1; margin-top: var(--glass-space-2);">
            {#each candidateAddresses as addr (addr)}
              {@const isLb = isLoopbackAddress(addr)}
              <label class="glass-checkbox-row">
                <input
                  type="checkbox"
                  checked={selectedAddresses.includes(addr)}
                  onchange={(e) => toggleAddress(addr, (e.currentTarget as HTMLInputElement).checked)}
                />
                <code>{addr}</code>
                {#if isLb}
                  <Badge tone="warning">Only works on this server PC</Badge>
                {:else}
                  <Badge tone="protected">Works on your local network</Badge>
                {/if}
              </label>
            {/each}
          </div>
        {/if}
      </div>

      <Input
        id="inst-custom-servers"
        label="Additional failover HTTPS addresses"
        type="text"
        placeholder="https://ruru.yourdomain.nz:8444, https://192.168.1.50:8444"
        bind:value={customServerInput}
        help="Optional server addresses agents can try if the primary address cannot be reached."
        style="margin-top: var(--glass-space-4);"
      />

      <Toggle
        id="require-approval"
        label="Require admin approval before new PCs activate"
        bind:checked={requireApproval}
        help="Tick this if the command could be seen by people you do not trust."
        style="margin-top: var(--glass-space-4);"
      />
    </details>

    <p class="glass-text-secondary" style="margin-top: var(--glass-space-3);">You will be asked to confirm with your passkey, because this installer lets new PCs join.</p>
    <div class="glass-action-row" style="margin-top: var(--glass-space-4);">
      <Button type="submit" loading={busy} disabled={!effectiveClientId}>
        {#if busy}
          Creating...
        {:else if selectedOS === 'windows'}
          Prepare Windows installer
        {:else}
          Create Linux install command
        {/if}
      </Button>
    </div>
  </form>

  {#if installCode}
    {#if installCode.kind === 'windows' && installCode.windows_download_url}
      <Card heading="Windows installer ready for {installCode.client_name}" style="margin-top: var(--glass-space-5);">
        <p>Copy this file to each computer and double click it; it works for {installCode.max_uses} computers until {formatExpiryDate(installCode.expires_at)}.</p>
        <div class="glass-action-row">
          <a class="glass-button glass-button--primary" href={installCode.windows_download_url} download={installCode.windows_filename || 'RuruSetup.exe'}>Download installer</a>
        </div>
        <p class="glass-notice glass-notice--warning" style="margin-top: var(--glass-space-4);">
          Windows may show a SmartScreen warning until Ruru has a code signing certificate.
        </p>
      </Card>
    {:else if installCode.kind === 'linux' && installCode.linux_command}
      <Card heading="Linux install command for {installCode.client_name}" style="margin-top: var(--glass-space-5);">
        <p>Run this line in a terminal on each Linux computer. It expires in 15 minutes ({formatExpiryDate(installCode.expires_at)}).</p>
        <pre class="glass-code-pre">{installCode.linux_command}</pre>
        <div class="glass-action-row" style="margin-top: var(--glass-space-4);">
          <Button variant="secondary" onclick={() => void copyCommand(installCode!.linux_command!, 'linux')}>
            {copiedKind === 'linux' ? 'Copied' : 'Copy'}
          </Button>
        </div>
      </Card>
    {/if}
  {/if}
</Card>

<Card heading="Active and recent enrollment tokens">
  <div class="glass-card-header-actions">
    <p class="glass-text-secondary" style="margin: 0; font-size: var(--glass-type-sm);">Ruru stores only SHA-256 token hashes. If you lost an earlier command, revoke it and click Generate fresh command to mint a new token cleanly.</p>
    <Button variant="secondary" loading={loadingTokens} onclick={() => void loadTokens(effectiveClientId)}>
      {loadingTokens ? 'Refreshing...' : 'Refresh tokens'}
    </Button>
  </div>

  {#if loadingTokens}
    <Skeleton lines={6} label="Loading enrollment tokens" />
  {:else if tokens.length === 0}
    <div class="glass-text-secondary">No enrollment tokens generated for your Company yet.</div>
  {:else}
    <Table
      columns={[
        { key: 'label', label: 'Label &amp; ID', sortable: true },
        { key: 'uses', label: 'Uses', sortable: true },
        { key: 'approval', label: 'Approval', sortable: false },
        { key: 'status', label: 'Status', sortable: true, nowrap: true },
        { key: 'expires', label: 'Expires', sortable: true, nowrap: true },
        { key: 'actions', label: 'Actions', sortable: false },
      ]}
      rows={tokens.map((tok) => {
        const st = tokenStatus(tok);
        return {
          id: tok.id,
          label: tok.label || 'Installer bundle',
          id_prefix: tok.id_prefix,
          uses: `${tok.uses} / ${tok.max_uses} (${tok.remaining_uses} left)`,
          approval: tok.require_approval ? 'Wait for approval' : 'Auto activate',
          approvalTone: tok.require_approval ? 'warning' : 'muted',
          status: st.text,
          statusTone: st.tone,
          expires: tok.expires_at,
          revoked: tok.revoked,
        };
      })}
      caption="Active and recent enrollment tokens with label, uses, approval requirement, status, expiry, and actions"
>
        {#snippet cell(row, col)}
        {#if col === 'label'}
          <strong>{row.label}</strong>
          <div class="glass-text-muted"><code>{row.id_prefix}...</code></div>
        {:else if col === 'approval'}
          <Badge tone={row.approvalTone === 'warning' ? 'warning' : 'info'}>{row.approval}</Badge>
        {:else if col === 'status'}
          <StatusPill tone={row.statusTone === 'protected' ? 'protected' : row.statusTone === 'warning' ? 'warning' : row.statusTone === 'danger' ? 'danger' : 'info'}>{row.status}</StatusPill>
        {:else if col === 'actions'}
          <Button variant="secondary" size="sm" onclick={() => void loadTokens(effectiveClientId)} disabled={busy}>
            Generate fresh command
          </Button>
          {#if !row.revoked}
            <Button variant="secondary" size="sm" onclick={() => void handleRevokeToken(String(row.id))} disabled={revokingId === row.id} style="margin-left: var(--glass-space-2);">
              {revokingId === row.id ? 'Revoking...' : 'Revoke'}
            </Button>
          {/if}
        {:else}
          {row[col] ?? ''}
        {/if}
      {/snippet}
    </Table>
  {/if}
</Card>

<style>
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
  .glass-notice--danger {
    background: var(--glass-status-danger-bg);
    border: 1px solid var(--glass-status-danger-border);
    color: var(--glass-status-danger);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-danger-glow);
  }
  .glass-text-secondary { color: var(--glass-text-secondary); font-size: var(--glass-type-sm); }
  .glass-text-muted { color: var(--glass-text-muted); font-size: var(--glass-type-sm); }

  .glass-action-row {
    display: flex;
    gap: var(--glass-space-3);
    align-items: center;
    flex-wrap: wrap;
  }

  .glass-form-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
    gap: var(--glass-space-4);
    margin-bottom: var(--glass-space-4);
  }

  .glass-field {
    display: grid;
    gap: var(--glass-space-2);
    align-items: start;
    grid-template-columns: max-content 1fr;
  }
  .glass-field__label {
    display: flex;
    align-items: center;
    gap: var(--glass-space-2);
    font-size: var(--glass-type-sm);
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-secondary);
  }

  .glass-fieldset {
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    border-radius: var(--glass-radius-md);
    padding: var(--glass-space-4);
    background: var(--glass-surface-fill);
    backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    -webkit-backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
  }
  .glass-fieldset legend {
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-primary);
    margin-bottom: var(--glass-space-3);
  }

  .glass-checkbox-list {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-2);
  }
  .glass-checkbox-row {
    display: flex;
    align-items: center;
    gap: var(--glass-space-3);
    cursor: pointer;
    font-size: var(--glass-type-base);
  }
  .glass-checkbox-row input[type="checkbox"] {
    width: 18px;
    height: 18px;
    accent-color: var(--glass-aurora-teal);
  }

  .glass-code-pre {
    background: var(--glass-surface-fill-dense);
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    border-radius: var(--glass-radius-sm);
    padding: var(--glass-space-3);
    overflow-x: auto;
    font-size: var(--glass-type-sm);
    line-height: 1.5;
    white-space: pre-wrap;
    word-break: break-all;
    color: var(--glass-text-primary);
  }

  .glass-details {
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    border-radius: var(--glass-radius-md);
    background: var(--glass-surface-fill);
    backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    -webkit-backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    padding: var(--glass-space-4);
    margin-top: var(--glass-space-4);
  }
  .glass-details summary {
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-primary);
    cursor: pointer;
    margin-bottom: var(--glass-space-3);
  }

  .glass-card-header-actions {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: var(--glass-space-4);
    margin-bottom: var(--glass-space-4);
  }
  .glass-os-choice {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-height: 42px;
    padding: 0 var(--glass-space-5);
    font-family: var(--glass-font);
    font-size: var(--glass-type-base);
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-primary);
    background: var(--glass-surface-fill);
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    border-radius: var(--glass-radius-sm);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm);
    cursor: pointer;
  }
  .glass-os-choice[aria-pressed='true'] {
    background: linear-gradient(135deg, var(--glass-btn-primary-from), var(--glass-btn-primary-to));
    color: var(--glass-text-inverse);
    box-shadow: var(--glass-shadow-md);
  }
</style>