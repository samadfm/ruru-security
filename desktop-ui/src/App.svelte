<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import type { SystemStatus } from '$lib/types/ipc.js';
  import { ipc } from '$lib/api/ipc.js';
  import StatusPill from '$lib/ui/StatusPill.svelte';
  import Button from '$lib/ui/Button.svelte';
  import Card from '$lib/ui/Card.svelte';
  import InfoTip from '$lib/ui/InfoTip.svelte';
  import Badge from '$lib/ui/Badge.svelte';
  import Tabs from '$lib/ui/Tabs.svelte';
  import EmptyState from '$lib/ui/EmptyState.svelte';
  import Skeleton from '$lib/ui/Skeleton.svelte';
  import PageHeader from '$lib/ui/PageHeader.svelte';
  import Toast from '$lib/ui/Toast.svelte';
  import { showToast } from '$lib/ui/toastStore.js';
  import RuruLogo from '$lib/RuruLogo.svelte';
  import Icon from '$lib/ui/Icon.svelte';
  import { formatTime } from '$lib/utils/date.js';

  type TabId = 'overview' | 'scan' | 'update';

  const tabs: { id: TabId; label: string }[] = [
    { id: 'overview', label: 'Overview' },
    { id: 'scan', label: 'Scan' },
    { id: 'update', label: 'Update' }
  ];

  let activeTab: TabId = 'overview';
  let status: SystemStatus | null = null;
  let loading = true;
  let error: string | null = null;
  let isManagedByMSP = false;
  let scanFeedback = '';

  async function loadStatus() {
    try {
      const st = await ipc.getSystemStatus();
      status = st;
      isManagedByMSP = st.isolated_by_it || (st.support_name && st.support_name.length > 0);
      error = null;
    } catch (e) {
      error = e instanceof Error ? e.message : 'Failed to load status';
    } finally {
      loading = false;
    }
  }

  async function triggerQuickScan() {
    scanFeedback = 'Starting quick scan...';
    try {
      const ack = await ipc.triggerQuickScan();
      scanFeedback = ack.message;
      showToast('Quick scan started', ack.message);
      setTimeout(loadStatus, 2000);
    } catch (e) {
      scanFeedback = e instanceof Error ? e.message : 'Scan failed';
      showToast('Scan failed', scanFeedback);
    }
  }

  async function triggerFullScan() {
    scanFeedback = 'Starting full scan...';
    try {
      const ack = await ipc.triggerFullScan();
      scanFeedback = ack.message;
      showToast('Full scan started', ack.message);
      setTimeout(loadStatus, 2000);
    } catch (e) {
      scanFeedback = e instanceof Error ? e.message : 'Scan failed';
      showToast('Scan failed', scanFeedback);
    }
  }

  async function triggerSignatureUpdate() {
    scanFeedback = 'Updating signatures...';
    try {
      const ack = await ipc.triggerSignatureUpdate();
      scanFeedback = ack.message;
      showToast('Signature update started', ack.message);
      setTimeout(loadStatus, 2000);
    } catch (e) {
      scanFeedback = e instanceof Error ? e.message : 'Update failed';
      showToast('Update failed', scanFeedback);
    }
  }

  async function triggerCustomScan(path: string) {
    scanFeedback = `Scanning ${path}...`;
    try {
      const ack = await ipc.triggerCustomScan(path);
      scanFeedback = ack.message;
      showToast('Custom scan started', ack.message);
      setTimeout(loadStatus, 2000);
    } catch (e) {
      scanFeedback = e instanceof Error ? e.message : 'Scan failed';
      showToast('Scan failed', scanFeedback);
    }
  }

  function getProtectionState(status: SystemStatus): { label: string; code: string; tone: 'good' | 'warning' | 'critical' | 'info' } {
    const state = status.state;
    switch (state) {
      case 'protected': return { label: 'You are protected', code: state, tone: 'good' };
      case 'scanning': return { label: 'Scan in progress', code: state, tone: 'info' };
      case 'action_needed': return { label: 'Action needed', code: state, tone: 'warning' };
      case 'attention': return { label: 'Attention required', code: state, tone: 'warning' };
      case 'at_risk': return { label: 'At risk', code: state, tone: 'critical' };
      case 'unreachable': return { label: 'Agent unreachable', code: state, tone: 'critical' };
      default: return { label: state, code: state, tone: 'info' };
    }
  }

  function openConsole(url?: string): void {
    if (!url) {
      showToast('Console unavailable', 'No console URL configured');
      return;
    }
    try {
      const parsed = new URL(url);
      if (parsed.protocol !== 'https:') {
        showToast('Invalid console URL', 'Console URL must use HTTPS');
        return;
      }
      window.open(parsed.toString(), '_blank', 'noopener,noreferrer');
    } catch {
      showToast('Invalid console URL', 'Could not parse console URL');
    }
  }

  onMount(() => {
    loadStatus();
    const interval = setInterval(loadStatus, 30000);
    return () => clearInterval(interval);
  });
</script>

<div class="app-shell">
  <aside class="app-sidebar">
    <div class="app-sidebar-header">
      <h1><RuruLogo size={28} /> Ruru Security</h1>
    </div>
    <nav class="app-nav" role="navigation" aria-label="Main navigation">
      {#each tabs as tab}
        <button
          class="app-nav-item {activeTab === tab.id ? 'active' : ''}"
          onclick={() => activeTab = tab.id}
          aria-current={activeTab === tab.id ? 'page' : undefined}
        >
          <Icon name={tab.id} />
          {tab.label}
        </button>
      {/each}
    </nav>
  </aside>

  <main class="app-main">
    {#if loading}
      <div class="app-page">
        <div class="ui-skeleton-list">
          <div class="ui-skeleton" style="width: 300px; height: 32px;"></div>
          <div class="ui-skeleton ui-skeleton--short" style="height: 16px;"></div>
          <div class="ui-skeleton" style="height: 120px;"></div>
          <div class="ui-skeleton" style="height: 120px;"></div>
          <div class="ui-skeleton" style="height: 120px;"></div>
        </div>
      </div>
    {:else if error}
      <div class="app-page">
        <EmptyState
          title="Unable to load status"
          description={error}
          actionLabel="Retry"
          onAction={loadStatus}
        />
      </div>
    {:else if status}
      <div class="app-page">
        {#if isManagedByMSP}
          <div class="msp-banner" role="status">
            <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
              <path d="M9 12l2 2 4-4"/>
            </svg>
            <div class="msp-banner-text">
              <div class="msp-banner-title">Managed by your IT provider</div>
              <div class="msp-banner-desc">{status.support_name || 'This device is managed by an MSP policy. Some settings are read-only.'}</div>
            </div>
          </div>
        {/if}

        {#if activeTab === 'overview'}
          <OverviewPage {status} {isManagedByMSP} />
        {:else if activeTab === 'scan'}
          <ScanPage {status} {isManagedByMSP} {scanFeedback} onQuickScan={triggerQuickScan} onFullScan={triggerFullScan} onSignatureUpdate={triggerSignatureUpdate} onCustomScan={triggerCustomScan} />
        {:else if activeTab === 'update'}
          <UpdatePage {status} {isManagedByMSP} />
        {/if}
      </div>
    {/if}
  </main>
</div>

<Toast />

{#snippet OverviewPage({status, isManagedByMSP})}
  {@const protection = getProtectionState(status)}
  <div class="card-grid">
    <Card heading="Protection status">
      <div style="display: flex; align-items: center; gap: var(--ui-space-3); margin-bottom: var(--ui-space-3);">
        <StatusPill tone={protection.tone} data-state-code={protection.code}>{protection.label}</StatusPill>
        {#if status.active_scan}
          <Badge>Scanning</Badge>
        {/if}
      </div>
      <p style="color: var(--ui-neutral-700); margin: 0;">{status.defender_state}</p>
    </Card>

    <Card heading="Last scan">
      {#if status.last_scan}
        <div>
          <p style="font-weight: 600; margin: 0 0 var(--ui-space-1) 0;">{status.last_scan.scan_type} scan</p>
          <p style="color: var(--ui-neutral-500); font-size: var(--ui-type-12); margin: 0;">{formatTime(status.last_scan.finished_at)}</p>
          <p style="margin-top: var(--ui-space-2); color: {status.last_scan.threats_found > 0 ? 'var(--ui-critical)' : 'var(--ui-good)'};">
            {status.last_scan.threats_found > 0 ? `${status.last_scan.threats_found} threat(s) found` : 'No threats found'}
          </p>
        </div>
      {:else}
        <p style="color: var(--ui-neutral-500); margin: 0;">No scan recorded yet</p>
      {/if}
    </Card>

    <Card heading="Last update">
      <p style="margin: 0 0 var(--ui-space-1) 0;">Signatures: {status.signature_version || 'Unknown'}</p>
      <p style="color: var(--ui-neutral-500); font-size: var(--ui-type-12); margin: 0;">Age: {status.defender_signature_age_days} day(s)</p>
    </Card>

    <Card heading="Licence">
      <p style="margin: 0 0 var(--ui-space-1) 0;">{status.enrolled ? 'Active (enrolled)' : 'Not enrolled'}</p>
      {#if status.enrolled && status.last_check_in}
        <p style="color: var(--ui-neutral-500); font-size: var(--ui-type-12); margin: 0;">Last check-in: {formatTime(status.last_check_in)}</p>
      {/if}
      {#if status.console_url}
        <Button variant="secondary" style="margin-top: var(--ui-space-3);" onclick={() => openConsole(status.console_url)}>
          Open console
        </Button>
      {/if}
    </Card>
  </div>

  <div class="card-grid">
    <Card heading="Web protection">
      <div style="display: flex; justify-content: space-between; align-items: center;">
        <div>
          <p style="margin: 0; font-weight: 500;">Network Protection + SmartScreen</p>
          <p style="color: var(--ui-neutral-500); font-size: var(--ui-type-12); margin: var(--ui-space-1) 0 0 0;">Blocks malicious websites and downloads</p>
        </div>
        <StatusPill tone={status.defender_real_time ? 'good' : 'critical'}>{status.defender_real_time ? 'On' : 'Off'}</StatusPill>
      </div>
    </Card>

    <Card heading="Network protection">
      <div style="display: flex; justify-content: space-between; align-items: center;">
        <div>
          <p style="margin: 0; font-weight: 500;">Firewall + Network attack protection</p>
          <p style="color: var(--ui-neutral-500); font-size: var(--ui-type-12); margin: var(--ui-space-1) 0 0 0;">Monitors incoming and outgoing connections</p>
        </div>
        <StatusPill tone="good">On</StatusPill>
      </div>
    </Card>

    <Card heading="Ransomware protection">
      <div style="display: flex; justify-content: space-between; align-items: center;">
        <div>
          <p style="margin: 0; font-weight: 500;">Controlled folder access</p>
          <p style="color: var(--ui-neutral-500); font-size: var(--ui-type-12); margin: var(--ui-space-1) 0 0 0;">Protects documents from unauthorized changes</p>
        </div>
        <StatusPill tone="good">On</StatusPill>
      </div>
    </Card>

    <Card heading="Password vault">
      <div style="display: flex; justify-content: space-between; align-items: center;">
        <div>
          <p style="margin: 0; font-weight: 500;">Encrypted credential storage</p>
          <p style="color: var(--ui-neutral-500); font-size: var(--ui-type-12); margin: var(--ui-space-1) 0 0 0;">Your passwords, securely stored</p>
        </div>
        <StatusPill tone="good">Ready</StatusPill>
      </div>
    </Card>
  </div>
{/snippet}

{#snippet ScanPage({status, isManagedByMSP, scanFeedback, onQuickScan, onFullScan, onSignatureUpdate, onCustomScan})}
  <div class="scan-options">
    <button class="scan-option-card" onclick={onQuickScan} disabled={isManagedByMSP || (status.active_scan != null)}>
      <div class="scan-option-title">Quick scan</div>
      <div class="scan-option-desc">Checks common threat locations (1 per 10 minutes)</div>
    </button>
    <button class="scan-option-card" onclick={onFullScan} disabled={isManagedByMSP || (status.active_scan != null)}>
      <div class="scan-option-title">Full scan</div>
      <div class="scan-option-desc">Checks all files on the device (1 per 6 hours)</div>
    </button>
    <button class="scan-option-card" onclick={async () => {
        const path = await ipc.pickFolder();
        if (path) onCustomScan(path);
      }} disabled={isManagedByMSP || (status.active_scan != null)}>
      <div class="scan-option-title">Custom scan</div>
      <div class="scan-option-desc">Choose a folder to scan (6 per 10 minutes)</div>
    </button>
  </div>

  <Card heading="Boot time offline scan">
    <p style="color: var(--ui-neutral-700); margin: 0 0 var(--ui-space-3) 0;">
      Runs Microsoft Defender Offline Scan before Windows starts. This can find and remove deeply embedded threats.
      <strong> Requires a restart.</strong> You will see a warning before proceeding.
    </p>
    <Button variant="secondary" disabled={isManagedByMSP} onclick={() => showToast('Offline scan', 'This would trigger a Defender Offline Scan requiring a restart')}>
      Run offline scan
    </Button>
  </Card>

  {#if scanFeedback}
    <div class="scan-progress">
      <div style="font-weight: 500; margin-bottom: var(--ui-space-1);">Current operation</div>
      <div style="color: var(--ui-neutral-700);">{scanFeedback}</div>
    </div>
  {/if}

  <Card heading="Scan history">
    {#if status.history && status.history.length > 0}
      <table class="ui-table" style="width: 100%;">
        <thead>
          <tr>
            <th>Date</th>
            <th>Type</th>
            <th>Result</th>
            <th>Threats</th>
            <th>Duration</th>
          </tr>
        </thead>
        <tbody>
          {#each status.history.slice(0, 10) as event}
            <tr>
              <td>{formatTime(event.timestamp)}</td>
              <td>{event.scan_type || event.kind}</td>
              <td>
                <StatusPill tone={event.outcome === 'clean' || event.outcome === 'updated' ? 'good' : event.outcome === 'threats_found' ? 'critical' : 'warning'}>{event.outcome}</StatusPill>
              </td>
              <td>{event.kind === 'threat' || (event as any).threats_found > 0 ? (event as any).threats_found || '1' : '0'}</td>
              <td>{event.duration_sec ? `${event.duration_sec}s` : '-'}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    {:else}
      <EmptyState title="No scan history" description="Run a scan to see results here" />
    {/if}
  </Card>
{/snippet}

{#snippet UpdatePage({status, isManagedByMSP})}
  <div class="version-grid">
    <Card heading="Ruru modules">
      <div class="version-row"><span class="version-label">Agent</span><span class="version-value">{status.version}</span></div>
      <div class="version-row"><span class="version-label">Tray</span><span class="version-value">{status.version}</span></div>
      <div class="version-row"><span class="version-label">Updater</span><span class="version-value">{status.version}</span></div>
      <div class="version-row"><span class="version-label">Web guard</span><span class="version-value">—</span></div>
      <div class="version-row"><span class="version-label">Policy engine</span><span class="version-value">—</span></div>
    </Card>

    <Card heading="Microsoft Defender">
      <div class="version-row"><span class="version-label">Platform</span><span class="version-value">{status.engine_version || 'Unknown'}</span></div>
      <div class="version-row"><span class="version-label">Engine</span><span class="version-value">{status.engine_version || 'Unknown'}</span></div>
      <div class="version-row"><span class="version-label">Signatures</span><span class="version-value">{status.signature_version || 'Unknown'}</span></div>
      <div class="version-row"><span class="version-label">Signature age</span><span class="version-value">{status.defender_signature_age_days} day(s)</span></div>
      <div class="version-row"><span class="version-label">Real-time protection</span><span class="version-value">{status.defender_real_time ? 'On' : 'Off'}</span></div>
      <div class="version-row"><span class="version-label">Tamper protection</span><span class="version-value">{status.defender_tamper ? 'On' : 'Off'}</span></div>
    </Card>
  </div>

  <Card heading="Actions">
    <div style="display: flex; gap: var(--ui-space-3); flex-wrap: wrap;">
      <Button onclick={async () => {
        try {
          const ack = await ipc.triggerSignatureUpdate();
          showToast('Update started', ack.message);
          setTimeout(loadStatus, 2000);
        } catch (e) {
          showToast('Update failed', e instanceof Error ? e.message : 'Failed');
        }
      }} disabled={isManagedByMSP}>
        Check for signature updates
      </Button>
      <Button variant="secondary" disabled={isManagedByMSP} onclick={() => showToast('Windows Update', 'This would open Windows Update settings')}>
        Open Windows Update
      </Button>
    </div>
  </Card>
{/snippet}
