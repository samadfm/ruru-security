<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { isLinux } from '../lib/device';
  import BarChart, { type ChartDatum } from '../lib/BarChart.svelte';
  import TrendChart from '../lib/TrendChart.svelte';
  import type {
    ApiAlert,
    ApiClient,
    ApiDevice,
    ApiInstallationDashboard,
    ApiScoreHistoryPoint,
    SetupStatusResponse,
  } from '../lib/api';
  import { severityLabel, type PageId } from '../lib/types';
import { PageHeader, OnboardingChecklist, type OnboardingStep, EmptyState, Badge, Card, Button } from '../lib/ui';
import help from '../lib/help/dashboard';
import { getPostureCatalogue, type ApiPostureCatalogueCheck } from '../lib/api';
import { fixActionText } from '../lib/findingLabels';

  interface Props {
    dashboard: ApiInstallationDashboard | null;
    scoreTrends?: ApiScoreHistoryPoint[];
    clients: ApiClient[];
    devices: ApiDevice[];
    alerts: ApiAlert[];
    onOpenClient: (id: string) => void;
    onOpenDevice: (id: string) => void;
    onNavigate: (page: PageId, navKey?: string, anchor?: string) => void;
    isHomeEdition?: boolean;
    installMode?: 'single_company' | 'provider';
    setupStatus?: SetupStatusResponse | null;
    currentUserEmail?: string;
  }

  let {
    dashboard,
    scoreTrends = [],
    clients,
    devices,
    alerts,
    onOpenClient,
    onOpenDevice,
    onNavigate,
    isHomeEdition = false,
    installMode = 'single_company',
    setupStatus = null,
    currentUserEmail = '',
  }: Props = $props();
  const isSingleCompany = $derived(installMode === 'single_company');

  let showScoreDrawer = $state(false);
  let postureCatalogue = $state<Record<string, ApiPostureCatalogueCheck>>({});

  const effectiveClients = $derived(
    dashboard?.clients && dashboard.clients.length > 0 ? dashboard.clients : clients
  );

  function getClientName(tenantId: string): string {
    const client = effectiveClients.find((c) => c.id === tenantId);
    return client?.name ?? 'Unknown client';
  }

  const onboardingDismissedKey = $derived(`ruru-onboarding-dismissed-${currentUserEmail}`);
  let onboardingDismissed = $state(false);

  function loadDismissedState(): void {
    if (typeof window !== 'undefined' && currentUserEmail) {
      try {
        const stored = window.localStorage.getItem(onboardingDismissedKey);
        onboardingDismissed = stored === 'true';
      } catch {
        onboardingDismissed = false;
      }
    }
  }

  function dismissOnboarding(): void {
    onboardingDismissed = true;
    if (typeof window !== 'undefined' && currentUserEmail) {
      try {
        window.localStorage.setItem(onboardingDismissedKey, 'true');
      } catch {
        // Ignore localStorage errors
      }
    }
  }

  const clientDeviceSum = $derived(
    effectiveClients.reduce((sum, c) => sum + (c.device_count ?? 0), 0)
  );

  const onboardingSteps = $derived<OnboardingStep[]>([
    ...(!isSingleCompany
      ? [
          {
            id: 'create-client',
            title: 'Create your first Client',
            description: 'A Client is an organisation you manage. Start by adding one.',
            done: effectiveClients.length > 0,
            buttonText: 'Add Client',
            buttonAction: () => onNavigate('clients'),
            infoTipText: 'Clients are the top-level containers for devices, policies, and alerts. Each Client has its own settings and device enrolment tokens.',
          },
        ]
      : []),
    {
      id: 'enroll-device',
      title: 'Enroll your first device',
      description: 'Install the Ruru agent on a computer to begin protection.',
      done: devices.length > 0,
      buttonText: 'Add devices',
      buttonAction: () => onNavigate('add-devices'),
      infoTipText: 'The agent runs locally and reports health, posture, and threats. You can create an installer from the Add devices page.',
    },
    {
      id: 'setup-email',
      title: 'Set up email and alerts',
      description: 'Configure outbound SMTP so the server can send alert emails and reports.',
      done: setupStatus?.smtp_configured === true,
      buttonText: 'Configure SMTP',
      buttonAction: () => onNavigate('settings', 'settings', 'server-addresses-heading'),
      infoTipText: 'SMTP is configured once for the whole installation. Use a preset (Microsoft 365, Google Workspace, Gmail) or enter custom settings. A test email button verifies the configuration.',
    },
    {
      id: 'check-posture',
      title: 'Check device posture and send a test alert',
      description: 'Verify the agent reports a security score and trigger a test alert to confirm notifications work.',
      done: devices.some((d) => d.posture_measured === true),
      buttonText: 'Open Health',
      buttonAction: () => onNavigate('health'),
      infoTipText: 'The Health page shows deterministic posture scores based on Windows security controls (Defender, BitLocker, Firewall, updates). A test alert can be sent from the Alerts page once SMTP is working.',
    },
  ]);
  const clientOnlineSum = $derived(
    effectiveClients.reduce((sum, c) => sum + (c.online_count ?? 0), 0)
  );

  const totalDevices = $derived(
    Math.max(dashboard?.total_devices ?? 0, clientDeviceSum, devices.length)
  );
  const onlineDevices = $derived(
    Math.max(
      dashboard?.online_devices ?? 0,
      clientOnlineSum,
      devices.filter((d) => d.online).length
    )
  );
  const offlineCount = $derived(Math.max(0, totalDevices - onlineDevices));

  const offlineOver24Hours = $derived.by(() => {
    const cutoff = Date.now() - 24 * 60 * 60 * 1000;
    return devices.filter((d) => !d.online && new Date(d.last_seen).getTime() < cutoff).length;
  });

  const pendingApprovals = $derived(devices.filter((d) => d.status === 'pending').length);

  const updatesWaiting = $derived(devices.filter((d) => d.pending_updates > 0).length);

  const avgScore = $derived.by(() => {
    if (dashboard && dashboard.total_devices > 0) {
      return dashboard.average_posture_score;
    }
    if (clientDeviceSum > 0) {
      const weighted = effectiveClients.reduce(
        (sum, c) => sum + (c.posture_score ?? 0) * (c.measured_device_count ?? 0),
        0
      );
      const measured = effectiveClients.reduce((sum, c) => sum + (c.measured_device_count ?? 0), 0);
      return measured > 0 ? Math.round(weighted / measured) : 0;
    }
    if (devices.length > 0) {
      const measuredDevices = devices.filter((d) => d.posture_measured);
      const total = measuredDevices.reduce((sum, d) => sum + (d.posture_score ?? 0), 0);
      return measuredDevices.length > 0 ? Math.round(total / measuredDevices.length) : 0;
    }
    return 0;
  });
  const measuredDeviceCount = $derived(
    effectiveClients.reduce((sum, c) => sum + (c.measured_device_count ?? 0), 0)
  );

  const openAlerts = $derived(alerts.filter((a) => !a.acknowledged));
  const sevCounts = $derived.by(() => {
    if (dashboard?.open_alerts_by_severity) {
      return dashboard.open_alerts_by_severity;
    }
    const counts: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const a of openAlerts) {
      counts[a.severity] = (counts[a.severity] ?? 0) + 1;
    }
    return counts;
  });
  const urgentCount = $derived((sevCounts.critical ?? 0) + (sevCounts.high ?? 0));
  const totalPendingUpdates = $derived(
    devices.reduce((sum, d) => sum + (d.pending_updates ?? 0), 0)
  );

  const fleetDeductions = $derived.by(() => {
    const map: Record<
      string,
      { id: string; title: string; count: number; totalDeduction: number; reason: string }
    > = {};
    for (const dev of devices) {
      for (const chk of dev.posture_checks ?? []) {
        if (chk.state !== 'fail' || chk.deduction <= 0) continue;
        const prev = map[chk.id];
        if (prev) {
          prev.count += 1;
          prev.totalDeduction += chk.deduction;
        } else {
          map[chk.id] = {
            id: chk.id,
            title: chk.title,
            count: 1,
            totalDeduction: chk.deduction,
            reason: chk.reason ?? '',
          };
        }
      }
    }
    return Object.values(map).sort((a, b) => b.totalDeduction - a.totalDeduction);
  });

  const scoreChartItems = $derived<ChartDatum[]>(
    effectiveClients.filter((c) => c.measured_device_count > 0).map((c) => ({
      label: c.name.slice(0, 22),
      value: c.measured_device_count > 0 ? c.posture_score : 0,
      max: 100,
      tone: c.posture_score >= 80 ? 'ok' : c.posture_score >= 60 ? 'warn' : 'danger',
    }))
  );

  const alertChartItems = $derived<ChartDatum[]>([
    { label: 'Critical', value: sevCounts.critical ?? 0, tone: 'danger' },
    { label: 'High', value: sevCounts.high ?? 0, tone: 'warn' },
    { label: 'Medium', value: sevCounts.medium ?? 0, tone: 'neutral' },
    { label: 'Low', value: sevCounts.low ?? 0, tone: 'ok' },
  ]);

  const osMixItems = $derived.by<ChartDatum[]>(() => {
    const counts: Record<string, number> = {};
    for (const d of devices) {
      const raw = (d.os_name || 'Unknown OS').trim();
      let bucket = raw;
      const low = raw.toLowerCase();
      if (low.includes('windows 11')) bucket = 'Windows 11';
      else if (low.includes('windows 10')) bucket = 'Windows 10';
      else if (low.includes('server')) bucket = 'Windows Server';
      else if (low.includes('linux') || low.includes('ubuntu') || low.includes('debian')) {
        bucket = 'Linux';
      }
      counts[bucket] = (counts[bucket] ?? 0) + 1;
    }
    return Object.entries(counts).map(([label, value]) => ({
      label: label.slice(0, 22),
      value,
      max: Math.max(1, devices.length),
      tone: 'neutral',
    }));
  });

  const defenderDevices = $derived(devices.filter((d) => !isLinux(d)));
  const defenderHealthItems = $derived<ChartDatum[]>([
    {
      label: 'Real-Time ON',
      value: defenderDevices.filter((d) => d.defender.real_time_protection).length,
      max: Math.max(1, defenderDevices.length),
      tone: 'ok',
    },
    {
      label: 'Tamper Protected',
      value: defenderDevices.filter((d) => d.defender.tamper_protected).length,
      max: Math.max(1, defenderDevices.length),
      tone: 'ok',
    },
    {
      label: 'Fresh Signatures',
      value: defenderDevices.filter((d) => d.defender.signature_age_days <= 1).length,
      max: Math.max(1, defenderDevices.length),
      tone: 'neutral',
    },
    {
      label: 'Patched (0 pending)',
      value: devices.filter((d) => d.pending_updates === 0).length,
      max: Math.max(1, devices.length),
      tone: 'ok',
    },
  ]);

  const diskPressureVolumes = $derived.by(() => {
    const out: { deviceId: string; hostname: string; mount: string; freePct: number; freeGB: number; sizeGB: number }[] = [];
    for (const dev of devices) {
      for (const dk of dev.disks ?? []) {
        if (dk.size_gb > 0 && dk.free_percent < 20) {
          out.push({
            deviceId: dev.id,
            hostname: dev.hostname,
            mount: dk.mount,
            freePct: dk.free_percent,
            freeGB: dk.free_gb,
            sizeGB: dk.size_gb,
          });
        }
      }
    }
    return out.sort((a, b) => a.freePct - b.freePct);
  });

  function severityBadgeClass(severity: string): 'protected' | 'warning' | 'danger' | 'info' {
    switch (severity) {
      case 'critical': return 'danger';
      case 'high': return 'warning';
      default: return 'info';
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

  import { onMount } from 'svelte';

  onMount(() => {
    loadDismissedState();
    void getPostureCatalogue()
      .then((catalogue) => {
        postureCatalogue = Object.fromEntries(catalogue.checks.map((check) => [check.id, check]));
      })
      .catch(() => {
        postureCatalogue = {};
      });
  });
</script>

{#snippet addDeviceAction()}
  <Button variant="secondary" onclick={() => onNavigate('add-devices')}>Add devices</Button>
{/snippet}

{#snippet addClientAction()}
  <Button variant="secondary" onclick={() => onNavigate('clients')}>Add Client</Button>
{/snippet}

{#snippet deviceScoresEmptyAction()}
  <Button variant="secondary" size="sm" onclick={() => {
    showScoreDrawer = false;
    onNavigate('devices');
  }}>
    Go to Devices
  </Button>
{/snippet}

<PageHeader title="Dashboard" detail="A summary of computers and security alerts." {help} />

{#if !isHomeEdition && !onboardingDismissed && onboardingSteps.some((s) => !s.done)}
  <OnboardingChecklist steps={onboardingSteps} onDismiss={dismissOnboarding} />
{/if}

{#if isHomeEdition}
  <!-- Home Edition Dashboard -->
  <div class="home-edition-dashboard">
    <Card heading="Family Security Score" subheading="Deterministic posture score across {totalDevices} device(s) in your family. Protection runs locally on each device even if this Server is unreachable.">
    <div class="score-panel" style="display: flex; align-items: center; gap: var(--glass-space-6); flex-wrap: wrap;">
      <Button variant="secondary" size="sm" ariaLabel={`Family security score ${avgScore} out of 100. Click to inspect deductions.`} onclick={() => {
        showScoreDrawer = true;
      }}>
        <span class="score-number">{measuredDeviceCount > 0 ? avgScore : 'Not measured yet'}</span>
        {#if measuredDeviceCount > 0}<span class="score-label">out of 100</span>{:else}<span class="score-label">Checks running...</span>{/if}
      </Button>

      <div>
        {#if offlineCount > 0}
          <button type="button" class="glass-card glass-card--dense" style="margin-bottom: var(--glass-space-4); padding: var(--glass-space-3); border-left: 3px solid var(--glass-status-warning); text-align: left; cursor: pointer;" aria-label="View {offlineCount} offline device(s)" onclick={() => onNavigate('devices', 'offline')}>
            <strong>{offlineCount} device(s) offline:</strong> Offline devices are not counted as healthy until they check in again.
          </button>
        {/if}
        <div class="action-row" style="display: flex; flex-wrap: wrap; gap: var(--glass-space-3);">
          <Button variant="secondary" onclick={() => { showScoreDrawer = true; }}>
            Why is my score {avgScore}?
          </Button>
          <Button variant="secondary" onclick={() => onNavigate('alerts')}>
            Review {urgentCount} priority alerts
          </Button>
        </div>
      </div>
    </div>
  </Card>

  <section class="glass-grid-4" aria-label="Key security metrics">
    <Card>
      <div class="metric-value" style="font-size: var(--glass-type-3xl); font-weight: var(--glass-weight-bold); line-height: 1.2; margin-bottom: var(--glass-space-1);">{onlineDevices} / {totalDevices}</div>
      <div class="metric-label" style="font-size: var(--glass-type-sm); color: var(--glass-text-secondary);">Devices online</div>
    </Card>
    <Card>
      <div class="metric-value" style="font-size: var(--glass-type-3xl); font-weight: var(--glass-weight-bold); line-height: 1.2; margin-bottom: var(--glass-space-1);">{urgentCount}</div>
      <div class="metric-label" style="font-size: var(--glass-type-sm); color: var(--glass-text-secondary);">Act now / Important alerts</div>
    </Card>
    <Card>
      <div class="metric-value" style="font-size: var(--glass-type-3xl); font-weight: var(--glass-weight-bold); line-height: 1.2; margin-bottom: var(--glass-space-1);">{totalPendingUpdates}</div>
      <div class="metric-label" style="font-size: var(--glass-type-sm); color: var(--glass-text-secondary);">Pending updates</div>
    </Card>
    <Card>
      <div class="metric-value" style="font-size: var(--glass-type-3xl); font-weight: var(--glass-weight-bold); line-height: 1.2; margin-bottom: var(--glass-space-1);">{devices.filter(d => d.modules?.web === true).length} / {totalDevices}</div>
      <div class="metric-label" style="font-size: var(--glass-type-sm); color: var(--glass-text-secondary);">Web protection active</div>
    </Card>
  </section>

  <section class="glass-grid-2">
    <TrendChart title="Family posture score trend (14 days)" points={scoreTrends} fallbackScore={avgScore} />
    <BarChart title="Defender &amp; update readiness" items={defenderHealthItems} />
  </section>

  <section class="glass-grid-2">
    <Card heading="Devices">
      {#if devices.length === 0}
        <EmptyState title="No devices yet" detail="Click Add devices to protect your family's computers." action={addDeviceAction} />
      {:else}
        <ul style="list-style: none; padding: 0; margin: 0; display: flex; flex-direction: column; gap: var(--glass-space-2);">
          {#each devices as dev (dev.id)}
            <li style="display: flex; align-items: center; justify-content: space-between; gap: var(--glass-space-3); padding: var(--glass-space-3); background: var(--glass-surface-fill); border-radius: var(--glass-radius-sm); border: 1px solid transparent; background-image: var(--glass-border); background-origin: border-box;">
              <div class="device-info">
                <strong>{dev.hostname}</strong>
                <span class="device-os" style="font-size: var(--glass-type-sm); color: var(--glass-text-muted); margin-left: var(--glass-space-3);">{dev.os_name || 'Unknown OS'}</span>
              </div>
              <div class="device-status" style="display: flex; align-items: center; gap: var(--glass-space-2);">
                <Badge tone={dev.online ? 'protected' : 'warning'}>{dev.online ? 'Online' : 'Offline'}</Badge>
                <Badge tone="default">{dev.posture_score}/100</Badge>
              </div>
            </li>
          {/each}
        </ul>
      {/if}
    </Card>

    <Card heading="Quick actions">
      <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: var(--glass-space-3);">
        <Button variant="secondary" onclick={() => onNavigate('protection-web-filtering')}>Web filtering</Button>
        <Button variant="secondary" onclick={() => onNavigate('protection-firewall')}>Firewall</Button>
        <Button variant="secondary" onclick={() => onNavigate('patches')}>Software updates</Button>
        <Button variant="secondary" onclick={() => onNavigate('protection-antivirus')}>Antivirus</Button>
      </div>
    </Card>

    <Card heading="Recent alerts">
      {#if openAlerts.length === 0}
        <EmptyState title="No open alerts right now" detail="Good job!" />
      {:else}
        <div class="glass-table-wrap">
          <table class="glass-table">
            <thead>
              <tr>
                <th>Severity</th>
                {#if !isSingleCompany}<th>Client</th>{/if}
                <th>Device</th>
                <th>Alert</th>
                <th>Time</th>
              </tr>
            </thead>
            <tbody>
              {#each openAlerts.slice(0, 5) as alert (alert.id)}
                <tr>
                  <td><Badge tone={severityBadgeClass(alert.severity)}>{severityLabel(alert.severity)}</Badge></td>
                  {#if !isSingleCompany}<td>{getClientName(alert.tenant_id)}</td>{/if}
                  <td>{alert.device_name || 'Unknown device'}</td>
                  <td>{alert.title}</td>
                  <td>{formatRelativeTime(alert.created_at)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
        {#if openAlerts.length > 5}
          <div style="margin-top: var(--glass-space-4);">
            <Button variant="secondary" onclick={() => onNavigate('alerts')}>
              View all {openAlerts.length} alerts
            </Button>
          </div>
        {/if}
      {/if}
    </Card>
  </section>
  </div>
{/if}
{#if !isHomeEdition}
  <!-- Standard/Pro Edition Dashboard (existing) -->
  <Card heading="Fleet Posture Score" subheading={isSingleCompany ? `Deterministic posture score across ${totalDevices} managed device(s). Agents keep protecting locally even if this Server is unreachable.` : `Deterministic posture score across ${totalDevices} managed device(s) in ${effectiveClients.length} Client organisation(s). Agents keep protecting locally even if this Server is unreachable.`}>
    <div class="score-panel" style="display: flex; align-items: center; gap: var(--glass-space-6); flex-wrap: wrap;">
      <Button variant="secondary" size="sm" ariaLabel={`Fleet security score ${avgScore} out of 100. Click to inspect deductions.`} onclick={() => {
        showScoreDrawer = true;
      }}>
        <span class="score-number">{measuredDeviceCount > 0 ? avgScore : 'Not measured yet'}</span>
        {#if measuredDeviceCount > 0}<span class="score-label">out of 100</span>{:else}<span class="score-label">Linux checks coming soon</span>{/if}
      </Button>

      <div>
        {#if offlineCount > 0}
          <button type="button" class="glass-card glass-card--dense" style="margin-bottom: var(--glass-space-4); padding: var(--glass-space-3); border-left: 3px solid var(--glass-status-warning); text-align: left; cursor: pointer;" aria-label="View {offlineCount} offline device(s)" onclick={() => onNavigate('devices', 'offline')}>
            <strong>{offlineCount} device(s) offline:</strong> Offline endpoints are never counted as healthy until they check in again.
          </button>
        {/if}
        <div class="action-row" style="display: flex; flex-wrap: wrap; gap: var(--glass-space-3);">
          <Button variant="secondary" onclick={() => { showScoreDrawer = true; }}>
            Why is my score {avgScore}?
          </Button>
          <Button variant="secondary" onclick={() => onNavigate('alerts')}>
            Review {urgentCount} priority alerts
          </Button>
        </div>
      </div>
    </div>
  </Card>

  <section class="glass-grid-4" aria-label="Key security metrics">
    <Card>
      <div class="metric-value" style="font-size: var(--glass-type-3xl); font-weight: var(--glass-weight-bold); line-height: 1.2; margin-bottom: var(--glass-space-1);">{onlineDevices} / {totalDevices}</div>
      <div class="metric-label" style="font-size: var(--glass-type-sm); color: var(--glass-text-secondary);">Devices online</div>
    </Card>
    <Card>
      <div class="metric-value" style="font-size: var(--glass-type-3xl); font-weight: var(--glass-weight-bold); line-height: 1.2; margin-bottom: var(--glass-space-1);">{isSingleCompany ? offlineCount : effectiveClients.length}</div>
      <div class="metric-label" style="font-size: var(--glass-type-sm); color: var(--glass-text-secondary);">{isSingleCompany ? 'Offline devices' : 'Managed Clients'}</div>
    </Card>
    <Card>
      <div class="metric-value" style="font-size: var(--glass-type-3xl); font-weight: var(--glass-weight-bold); line-height: 1.2; margin-bottom: var(--glass-space-1);">{urgentCount}</div>
      <div class="metric-label" style="font-size: var(--glass-type-sm); color: var(--glass-text-secondary);">Critical / High alerts</div>
    </Card>
    <Card>
      <div class="metric-value" style="font-size: var(--glass-type-3xl); font-weight: var(--glass-weight-bold); line-height: 1.2; margin-bottom: var(--glass-space-1);">{totalPendingUpdates}</div>
      <div class="metric-label" style="font-size: var(--glass-type-sm); color: var(--glass-text-secondary);">Pending Windows Updates</div>
    </Card>
  </section>

  {#if totalDevices > 0}
  <section class="glass-grid-3" aria-label="Key fleet metrics">
    <Card>
      <div class="metric-value">{offlineOver24Hours}</div>
      <div class="metric-label">Offline over 24 hours</div>
    </Card>
    <Card>
      <div class="metric-value">{pendingApprovals}</div>
      <div class="metric-label">Pending approvals</div>
    </Card>
    <Card>
      <div class="metric-value">{updatesWaiting}</div>
      <div class="metric-label">Updates waiting</div>
    </Card>
  </section>
  {:else if dashboard}
  <EmptyState
    title="No devices yet"
    detail="Install the Ruru agent on a computer to begin protection. Click Add devices to create an installer."
    action={addDeviceAction}
  />
  {/if}

  <section class="glass-grid-2">
    <TrendChart title="Fleet posture score trend (14 days)" points={scoreTrends} fallbackScore={avgScore} />
    <BarChart title="Microsoft Defender &amp; patch readiness" items={defenderHealthItems} />
  </section>

  <section class="glass-grid-2">
    {#if !isSingleCompany}
      <BarChart title="Security score by Client" unit="/100" items={scoreChartItems} />
    {/if}
    <BarChart title="Open alerts by severity" items={alertChartItems} />
  </section>

  <section class="glass-grid-2">
    <BarChart title="Device operating system mix" items={osMixItems} />

    <Card heading="Storage &amp; disk pressure (&lt; 20% free)">
      {#if diskPressureVolumes.length === 0}
        <EmptyState title="All storage healthy" detail="All reported storage volumes across {devices.length} device(s) have healthy free space (&ge; 20%)." />
      {:else}
        <div class="glass-table-wrap">
          <table class="glass-table">
            <thead>
              <tr>
                <th>Device</th>
                <th>Volume</th>
                <th>Free</th>
              </tr>
            </thead>
            <tbody>
              {#each diskPressureVolumes as v (`${v.deviceId}-${v.mount}`)}
                <tr>
                  <td>
                    <Button variant="ghost" size="sm" onclick={() => onOpenDevice(v.deviceId)}>{v.hostname}</Button>
                  </td>
                  <td><code>{v.mount}</code></td>
                  <td>
                    <Badge tone={v.freePct < 10 ? 'danger' : 'warning'}>
                      {v.freeGB} GB / {v.sizeGB} GB ({v.freePct}%)
                    </Badge>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </Card>
  </section>

  {#if !isSingleCompany}
  <Card heading="Client risk heatmap">
    {#if effectiveClients.length === 0}
      <EmptyState title="No Clients yet" detail="Create your first Client from the Clients page." action={addClientAction} />
    {:else}
      <div style="display: grid; grid-template-columns: repeat(auto-fill, minmax(180px, 1fr)); gap: var(--glass-space-3); margin-top: var(--glass-space-3);">
        {#each effectiveClients as c (c.id)}
          {@const tileCls =
            c.device_count === 0
              ? 'glass-card'
              : c.posture_score >= 80 && c.online_count === c.device_count
                ? 'glass-card'
                : c.posture_score >= 60
                  ? 'glass-card'
                  : 'glass-card'}
          <button type="button" class={tileCls} style="padding: var(--glass-space-4); text-align: left; cursor: pointer; border-left: 4px solid {c.device_count === 0 ? 'var(--glass-border)' : c.posture_score >= 80 && c.online_count === c.device_count ? 'var(--glass-status-protected)' : c.posture_score >= 60 ? 'var(--glass-status-warning)' : 'var(--glass-status-danger)'};" onclick={() => onOpenClient(c.id)}>
            <strong>{c.name}</strong>
            <div style="font-size: var(--glass-type-xl); font-weight: var(--glass-weight-bold); margin: var(--glass-space-2) 0;">{c.posture_score}/100</div>
            <span class="meta-line" style="font-size: var(--glass-type-sm); color: var(--glass-text-muted);">{c.online_count} / {c.device_count} online</span>
          </button>
        {/each}
      </div>
    {/if}
  </Card>
  {/if}

  <section class="glass-grid-2">
    <Card heading="Top fleet posture risks">
      {#if fleetDeductions.length === 0}
        <EmptyState title="No failing security controls" detail="No failing security controls reported across connected devices." />
      {:else}
        <div class="glass-table-wrap">
          <table class="glass-table">
            <thead>
              <tr>
                <th>Control &amp; why it matters</th>
                <th>Devices</th>
                <th>Avg impact</th>
                <th>Fix action</th>
              </tr>
            </thead>
            <tbody>
              {#each fleetDeductions.slice(0, 6) as item (item.id)}
                {@const catalogueCheck = postureCatalogue[item.id]}
                <tr>
                  <td>
                    <strong>{item.title}</strong>
                    {#if item.reason}
                      <div class="meta-line" style="font-size: var(--glass-type-sm); color: var(--glass-text-secondary);">{item.reason}</div>
                    {/if}
                    {#if catalogueCheck?.reason}
                      <div class="meta-line" style="font-style: italic; color: var(--glass-text-muted); font-size: var(--glass-type-sm);">{catalogueCheck.reason}</div>
                    {/if}
                  </td>
                  <td>{item.count}</td>
                  <td><span style="font-weight: var(--glass-weight-bold); color: var(--glass-status-danger);">-{Math.round(item.totalDeduction / item.count)} pts</span></td>
                  <td>
                    {#if catalogueCheck}
                      <div class="fix-action-hint" data-check-id={item.id} style="font-size: var(--glass-type-sm); color: var(--glass-text-muted);">
                        {fixActionText(item.id, catalogueCheck.fix.manual.length > 0)}
                      </div>
                    {:else}
                      <span class="meta-line" style="font-size: var(--glass-type-sm); color: var(--glass-text-muted);">Fix steps not available</span>
                    {/if}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </Card>

    <Card heading="Recent open alerts">
      {#if openAlerts.length === 0}
        <EmptyState title="No open alerts right now" detail="All clear." />
      {:else}
        <div class="glass-table-wrap">
          <table class="glass-table">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Client</th>
                <th>Device</th>
                <th>Alert</th>
                <th>Time</th>
              </tr>
            </thead>
            <tbody>
              {#each openAlerts.slice(0, 5) as alert (alert.id)}
                <tr>
                  <td><Badge tone={alert.severity === 'critical' ? 'danger' : alert.severity === 'high' ? 'warning' : 'info'}>{severityLabel(alert.severity)}</Badge></td>
                  <td>{getClientName(alert.tenant_id)}</td>
                  <td>
                    {#if alert.device_id}
                      <Button variant="ghost" size="sm" onclick={() => onOpenDevice(alert.device_id!)}>{alert.device_name ?? alert.device_id}</Button>
                    {:else}
                      <span style="color: var(--glass-text-muted);">-</span>
                    {/if}
                  </td>
                  <td>{alert.title}</td>
                  <td>{formatRelativeTime(alert.created_at)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </Card>
  </section>
{/if}

{#if showScoreDrawer}
  <div class="glass-drawer-overlay" role="presentation" onclick={(event) => { if (event.target === event.currentTarget) showScoreDrawer = false; }}>
    <div class="glass-drawer" role="dialog" aria-modal="true" aria-label="Fleet score breakdown">
      <header class="glass-drawer__header">
        <h2 class="glass-drawer__title">Why is my Fleet Score {avgScore}/100?</h2>
        <Button variant="secondary" onclick={() => { showScoreDrawer = false; }}>Close</Button>
      </header>

      <div class="glass-card" style="padding: var(--glass-space-4);">
        Each enrolled endpoint starts at <strong>100</strong> and receives deterministic point
        deductions for failing Windows security controls (Defender real time protection, Tamper
        Protection, BitLocker encryption, Windows Firewall, UAC, SMBv1, RDP NLA, SmartScreen, and
        updates).
      </div>

      {#if offlineCount > 0}
        <div class="glass-card" style="padding: var(--glass-space-4); border-left: 3px solid var(--glass-status-danger);">
          <strong>{offlineCount} offline endpoint(s):</strong> Offline endpoints are never counted
          as healthy. Check network reachability or restart the RuruAgent service.
        </div>
      {/if}

      {#if fleetDeductions.length > 0}
        <h3 style="font-size: var(--glass-type-lg); font-weight: var(--glass-weight-semibold); margin: var(--glass-space-5) 0 var(--glass-space-3);">Top point deductions across your fleet</h3>
        <div style="display: flex; flex-direction: column; gap: var(--glass-space-3);">
          {#each fleetDeductions as item (item.id)}
            <div class="glass-card" style="padding: var(--glass-space-4);">
              <div style="display: flex; align-items: center; justify-content: space-between; gap: var(--glass-space-3);">
                <strong>{item.title}</strong>
                <span style="font-weight: var(--glass-weight-bold); color: var(--glass-status-danger);">-{Math.round(item.totalDeduction / item.count)} pts avg</span>
              </div>
              <div style="font-size: var(--glass-type-sm); color: var(--glass-text-secondary);">
                Failing on {item.count} device(s) · <code>{item.id}</code>
              </div>
              {#if item.reason}
                <div style="font-size: var(--glass-type-sm); color: var(--glass-text-secondary); margin-top: var(--glass-space-2);">{item.reason}</div>
              {/if}
            </div>
          {/each}
        </div>
      {/if}

      <h3 style="font-size: var(--glass-type-lg); font-weight: var(--glass-weight-semibold); margin: var(--glass-space-5) 0 var(--glass-space-3);">Device scores</h3>
      {#if devices.length === 0}
        <EmptyState
          title="No enrolled devices reported yet"
          detail="Devices will appear here once they check in."
          action={deviceScoresEmptyAction}
        />
      {:else}
        <div style="display: flex; flex-direction: column; gap: var(--glass-space-3);">
          {#each devices as dev (dev.id)}
            <div class="glass-card" style="padding: var(--glass-space-4);">
              <div style="display: flex; align-items: center; justify-content: space-between; gap: var(--glass-space-3);">
                <Button variant="ghost" onclick={() => { showScoreDrawer = false; onOpenDevice(dev.id); }}>{dev.hostname}</Button>
                <Badge tone={dev.online ? 'protected' : 'danger'}>
                  {dev.online ? `${dev.posture_score}/100` : `Offline (${dev.posture_score}/100)`}
                </Badge>
              </div>
              <div style="font-size: var(--glass-type-sm); color: var(--glass-text-secondary); margin-top: var(--glass-space-2);">
                {#if !isLinux(dev)}
                  Defender RTP: {dev.defender.real_time_protection ? 'On' : 'Off'} · Tamper
                  Protection: {dev.defender.tamper_protected ? 'On' : 'Off'} ·
                {/if}
                Pending updates: {dev.pending_updates}
              </div>
            </div>
          {/each}
        </div>
      {/if}
    </div>
  </div>
{/if}

<style>
  .device-info {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-1);
  }
  .device-os {
    color: var(--glass-text-muted);
    font-size: var(--glass-type-xs);
  }
  .device-status {
    color: var(--glass-text-secondary);
    font-size: var(--glass-type-sm);
  }
  .home-edition-dashboard {
    display: grid;
    gap: var(--glass-space-5);
    margin-top: var(--glass-space-4);
  }
  .metric-value {
    font-size: var(--glass-type-3xl);
    font-weight: var(--glass-weight-bold);
    line-height: 1.2;
    margin-bottom: var(--glass-space-1);
  }
  .metric-label {
    font-size: var(--glass-type-sm);
    color: var(--glass-text-secondary);
  }
</style>
