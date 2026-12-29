<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { Button, Card, EmptyState, InfoTip, Input, Modal, PageHeader, Select, Skeleton, StatusPill, Textarea } from '../lib/ui';
  import help from '../lib/help/health';
  import { isLinux } from '../lib/device';
  import {
    getHealth,
    getPostureCatalogue,
    ruruApi,
    type ApiClient,
    type ApiDevice,
    type ApiHealthExemption,
    type ApiHealthReport,
    type ApiHealthRule,
    type ApiPostureCatalogueCheck,
    type AuthMeResponse,
  } from '../lib/api';
  import SignedCommandModal from '../components/SignedCommandModal.svelte';
  import { healthRuleStateLabel, exemptActionText } from '../lib/findingLabels';

  interface Props {
    devices: ApiDevice[];
    clients?: ApiClient[];
    selectedClientId?: string;
    currentAdmin?: AuthMeResponse['admin'] | null;
    onAddDevices: () => void;
  }

  let {
    devices,
    clients = [],
    selectedClientId = '',
    currentAdmin = null,
    onAddDevices,
  }: Props = $props();

  let report = $state<ApiHealthReport | null>(null);
  let catalogue = $state<Record<string, ApiPostureCatalogueCheck>>({});
  let loading = $state(true);
  let error = $state('');

  const isOwner = $derived(currentAdmin?.role === 'owner');

  const categories = [
    { id: 'viruses', title: 'Viruses' },
    { id: 'updates', title: 'Updates' },
    { id: 'data', title: 'Your data' },
    { id: 'accounts', title: 'Accounts' },
    { id: 'network', title: 'Network' },
    { id: 'visibility', title: 'Visibility' },
  ];
  const deviceNames = $derived(new Map(devices.map((device) => [device.id, device.hostname])));
  const newestReport = $derived.by(() => {
    const newest = devices
      .map((device) => Date.parse(device.last_seen))
      .filter(Number.isFinite)
      .sort((a, b) => b - a)[0];
    return newest ? new Date(newest).toLocaleString() : 'No device reports yet';
  });
  const attentionCount = $derived(
    report?.rules.filter((rule) => rule.status === 'failing' || rule.status === 'warning').length ?? 0
  );
  const fixFirst = $derived(
    [...(report?.rules ?? [])]
      .filter((rule) => rule.status === 'failing' || rule.status === 'warning')
      .sort((a, b) => severityWeight(b.severity) * affectedCount(b) - severityWeight(a.severity) * affectedCount(a))
      .slice(0, 3)
  );
  const activeExemptions = $derived(report?.exemptions ?? []);
  const scored = $derived((report?.formula.possible ?? 0) > 0);
  const summaryLine = $derived.by(() => {
    if (!scored) return 'No computer has reported its checks yet';
    if (attentionCount === 0) return 'Your business is in good shape';
    return `${attentionCount} ${attentionCount === 1 ? 'thing needs' : 'things need'} attention`;
  });
  const coverageLine = $derived.by(() => {
    if (!report) return '';
    const total = report.coverage.devices_total;
    const missing = Math.max(0, total - report.coverage.measured);
    const checked = `We checked ${report.coverage.rules_active} things across ${total} ${total === 1 ? 'computer' : 'computers'}.`;
    return missing === 0 ? checked : `${checked} ${missing} ${missing === 1 ? 'computer is' : 'computers are'} not measured yet.`;
  });

  onMount(() => {
    void load();
  });

  $effect(() => {
    void selectedClientId;
    void load();
  });

  async function load(): Promise<void> {
    loading = true;
    error = '';
    try {
      const [health, posture] = await Promise.all([
        getHealth(selectedClientId || undefined),
        getPostureCatalogue(),
      ]);
      report = health;
      catalogue = Object.fromEntries(posture.checks.map((check) => [check.id, check]));
    } catch (err) {
      error = err instanceof Error ? err.message : 'The health report could not be loaded.';
    } finally {
      loading = false;
    }
  }

  function severityWeight(severity: string): number {
    switch (severity) {
      case 'critical':
        return 4;
      case 'high':
        return 3;
      case 'medium':
        return 2;
      default:
        return 1;
    }
  }
  function affectedCount(rule: ApiHealthRule): number {
    return rule.affected_device_ids.length;
  }
  function statusLabelWithCode(rule: ApiHealthRule): { label: string; code: string } {
    return healthRuleStateLabel(rule.status);
  }
  function statusTone(rule: ApiHealthRule): 'good' | 'warning' | 'critical' | 'info' {
    if (rule.status === 'passing') return 'good';
    if (rule.status === 'failing') return 'critical';
    if (rule.status === 'warning' || rule.counts.stale > 0) return 'warning';
    return 'info';
  }
  function formulaStatus(status: string): string {
    switch (status) {
      case 'passing':
        return 'Good';
      case 'warning':
      case 'failing':
        return 'Needs attention';
      case 'planned':
        return 'Coming soon';
      default:
        return 'Not measured';
    }
  }
  function ruleTitle(ruleID: string): string {
    return report?.rules.find((rule) => rule.id === ruleID)?.plain_title ?? 'Health check';
  }
  function rulesFor(category: string): ApiHealthRule[] {
    return (report?.rules ?? []).filter((rule) => rule.category === category);
  }
  function manualSteps(checkID: string | undefined): string[] {
    return checkID ? catalogue[checkID]?.fix.manual ?? [] : [];
  }
  function formatExemptionScope(ex: ApiHealthExemption): string {
    if (ex.device_id) {
      const host = ex.device_hostname || deviceNames.get(ex.device_id) || '1 computer';
      return ex.client_name ? `${host} (${ex.client_name})` : host;
    }
    return ex.client_name ? `All computers in ${ex.client_name}` : 'All computers in Client';
  }
  function formatDate(iso: string): string {
    const ms = Date.parse(iso);
    return Number.isFinite(ms) ? new Date(ms).toLocaleDateString() : iso;
  }

  // Signed fix (B-017): only Windows devices of one Client can take firewall.enable.
  let activeFixModal = $state<{ clientId: string; targetIds: string[]; targetNames: string[] } | null>(null);

  function windowsFixTargets(rule: ApiHealthRule): ApiDevice[] {
    const affected = devices.filter((d) => rule.affected_device_ids.includes(d.id) && !isLinux(d));
    const first = affected[0];
    return first ? affected.filter((d) => d.tenant_id === first.tenant_id) : [];
  }

  function openFirewallFix(rule: ApiHealthRule): void {
    const targets = windowsFixTargets(rule);
    const first = targets[0];
    if (!first) return;
    activeFixModal = {
      clientId: first.tenant_id,
      targetIds: targets.map((d) => d.id),
      targetNames: targets.map((d) => d.hostname),
    };
  }

  // Health risk exemption modal state (B-053 Item 1: Exempt only, never Ignore; score unchanged).
  let exemptRule = $state<ApiHealthRule | null>(null);
  let exemptClientId = $state('');
  let exemptScope = $state<'client' | 'device'>('device');
  let exemptDeviceId = $state('');
  let exemptDays = $state('30');
  let exemptReason = $state('');
  let exemptControl = $state('');
  let exemptSaving = $state(false);
  let exemptErr = $state('');
  let revokingId = $state('');

  const availableClients = $derived.by(() => {
    if (clients.length > 0) return clients;
    const seen: Record<string, boolean> = {};
    const out: ApiClient[] = [];
    for (const d of devices) {
      if (!seen[d.tenant_id]) {
        seen[d.tenant_id] = true;
        out.push({
          id: d.tenant_id,
          name: 'Current Client',
          legal_name: '',
          country: '',
          nzbn: '',
          industry: '',
          website: '',
          address: '',
          phone: '',
          timezone: 'Pacific/Auckland',
          contacts: { primary: { name: '', role: '', email: '', phone: '' }, technical: { name: '', role: '', email: '', phone: '' }, billing: { name: '', role: '', email: '', phone: '' } },
          contact_email: '',
          support_email: '',
          alert_email: '',
          is_self: false,
          plan: '',
          device_limit: 0,
          start_date: '',
          tags: [],
          default_modules: {},
          device_count: 0,
          online_count: 0,
          posture_score: 0,
          measured_device_count: 0,
          created_at: '',
        });
      }
    }
    return out;
  });

  const devicesInExemptClient = $derived(
    devices.filter((d) => d.tenant_id === exemptClientId)
  );

  function openExemptModal(rule: ApiHealthRule): void {
    exemptErr = '';
    exemptReason = '';
    exemptControl = '';
    exemptDays = '30';
    const firstAffected = devices.find((d) => rule.affected_device_ids.includes(d.id));
    const defaultClient =
      selectedClientId || firstAffected?.tenant_id || availableClients[0]?.id || '';
    exemptClientId = defaultClient;
    const candidateDevs = devices.filter((d) => d.tenant_id === defaultClient);
    const defaultDev =
      firstAffected && firstAffected.tenant_id === defaultClient
        ? firstAffected.id
        : candidateDevs[0]?.id || '';
    if (defaultDev) {
      exemptScope = 'device';
      exemptDeviceId = defaultDev;
    } else {
      exemptScope = 'client';
      exemptDeviceId = '';
    }
    exemptRule = rule;
  }

  function closeExemptModal(): void {
    if (exemptSaving) return;
    exemptRule = null;
    exemptErr = '';
  }

  async function submitExemption(e: SubmitEvent): Promise<void> {
    e.preventDefault();
    if (!exemptRule) return;
    exemptErr = '';
    const trimmedReason = exemptReason.trim();
    if (trimmedReason.length < 20) {
      exemptErr = 'Enter a reason of at least 20 characters explaining why this risk is temporarily accepted.';
      return;
    }
    const days = Number.parseInt(exemptDays, 10);
    if (!Number.isFinite(days) || days < 1 || days > 90) {
      exemptErr = 'Expiry must be between 1 and 90 days. Permanent exemptions are not allowed.';
      return;
    }
    if (!exemptClientId) {
      exemptErr = 'Choose a Client for this exemption.';
      return;
    }
    if (exemptScope === 'device' && !exemptDeviceId) {
      exemptErr = 'Choose a computer or switch scope to the entire Client.';
      return;
    }
    exemptSaving = true;
    try {
      await ruruApi.createHealthExemption({
        client_id: exemptClientId,
        device_id: exemptScope === 'device' ? exemptDeviceId : undefined,
        rule_id: exemptRule.id,
        reason: trimmedReason,
        compensating_control: exemptControl.trim() || undefined,
        expires_days: days,
      });
      exemptRule = null;
      await load();
    } catch (err) {
      exemptErr = err instanceof Error ? err.message : 'Could not save health exemption.';
    } finally {
      exemptSaving = false;
    }
  }

  async function handleRevokeExemption(ex: ApiHealthExemption): Promise<void> {
    revokingId = ex.id;
    error = '';
    try {
      await ruruApi.revokeHealthExemption(ex.client_id, ex.id);
      await load();
    } catch (err) {
      error = err instanceof Error ? err.message : 'Could not end health exemption.';
    } finally {
      revokingId = '';
    }
  }
</script>

{#if loading}
  <PageHeader title="Business health" detail="A clear view of computer health checks." {help} />
  <Card>
    <Skeleton lines={3} label="Loading health summary" />
    <Skeleton lines={5} label="Loading health checks" />
  </Card>
{:else if error}
  <PageHeader title="Business health" detail="A clear view of computer health checks." {help} />
  <Card><EmptyState title="Could not load health" detail={error}>{#snippet action()}<Button onclick={() => void load()}>Try again</Button>{/snippet}</EmptyState></Card>
{:else if devices.length === 0}
  <PageHeader title="Business health" detail="A clear view of computer health checks." {help} />
  <Card><EmptyState title="No computers yet" detail="Add a computer to see its health checks.">{#snippet action()}<Button onclick={onAddDevices}>Add your first computer</Button>{/snippet}</EmptyState></Card>
{:else if report}
  <PageHeader title="Business health" detail="A clear view of computer health checks." {help} />
  <Card>
    <section class="health-header" aria-labelledby="health-summary-heading">
      <div class="health-copy">
        <p class="eyebrow">Your computers</p>
        <h2 id="health-summary-heading">{summaryLine}</h2>
        <p class="muted">Newest computer report: {newestReport}<InfoTip text="The latest check in time reported by any enrolled computer." /></p>
        {#if activeExemptions.length > 0}
          <p class="muted">
            {activeExemptions.length} {activeExemptions.length === 1 ? 'accepted risk exemption is' : 'accepted risk exemptions are'} active. The score still counts exempted gaps until they are fixed.
          </p>
        {/if}
        <details class="score-hint">
          <summary>How is this worked out<InfoTip text="The score uses measured rules and their weights. Checks not measured yet do not count as failures, and exempted gaps still count in the score." /></summary>
          <p>The score adds the points earned for each measured rule and compares them with the points available.</p>
          <table class="formula-table"><caption class="visually-hidden">Health score formula inputs</caption>
            <thead><tr><th>Rule<InfoTip text="The health check used in the score." /></th><th>Weight<InfoTip text="Higher weights have a larger effect on the score." /></th><th>Status</th><th>Points<InfoTip text="Points earned out of the maximum for this rule." /></th></tr></thead>
            <tbody>{#each report.formula.inputs as input (input.rule_id)}<tr><td>{ruleTitle(input.rule_id)}</td><td>{input.weight}</td><td>{formulaStatus(input.status)}</td><td>{input.credit * input.weight} of {2 * input.weight}</td></tr>{/each}</tbody>
          </table>
        </details>
      </div>
      <div class="score-ring" class:score-ring--empty={!scored} style={`--score: ${scored ? report.score : 0}`} role="img" aria-label={scored ? `Health score ${report.score} out of 100` : 'Health score not measured yet'}>
        <div class="score-ring__center">{#if scored}<strong>{report.score}</strong><span>out of 100</span>{:else}<strong>Not measured</strong><span>yet</span>{/if}</div>
      </div>
    </section>
  </Card>

  {#if fixFirst.length > 0}
    <section class="section-block" aria-labelledby="fix-first-title">
      <div class="section-heading"><div><p class="eyebrow">Next steps</p><h2 id="fix-first-title">Fix these first</h2></div></div>
      <div class="health-rule-grid">
        {#each fixFirst as rule (rule.id)}
          {@const label = statusLabelWithCode(rule)}
          <Card heading={rule.plain_title}>
            <div class="health-rule-card">
              <div class="pill-row">
                <span data-status-code={label.code}><StatusPill tone={statusTone(rule)}>{label.label}</StatusPill></span>
                {#if (rule.exemptions?.length ?? 0) > 0}
                  <StatusPill tone="info">Exempt</StatusPill>
                {/if}
              </div>
              <p>{rule.business_risk}</p>
              {#if (rule.exemptions?.length ?? 0) > 0}
                <div class="exempt-callout">
                  {#each rule.exemptions ?? [] as ex (ex.id)}
                    <div class="exempt-callout__item">
                      <strong>Exempt ({formatExemptionScope(ex)}):</strong> {ex.reason}
                      <div class="exempt-callout__meta">
                        Approved by {ex.created_by} · Expires {formatDate(ex.expires_at)}
                      </div>
                    </div>
                  {/each}
                </div>
              {/if}
              <details><summary>{affectedCount(rule)} {affectedCount(rule) === 1 ? 'computer' : 'computers'} affected</summary><ul>{#each rule.affected_device_ids as id (id)}<li>{deviceNames.get(id) ?? 'Computer'}</li>{/each}</ul></details>
              <div class="card-actions">
                {#if rule.id === 'RURU-HR-0004' && windowsFixTargets(rule).length > 0}
                  <Button onclick={() => openFirewallFix(rule)}>Turn Windows Firewall on for {windowsFixTargets(rule).length} {windowsFixTargets(rule).length === 1 ? 'computer' : 'computers'}</Button>
                {/if}
                {#if isOwner}
                  <Button variant="secondary" title="Record a temporary exemption that hides this failing check for a chosen time." onclick={() => openExemptModal(rule)}>Record exemption</Button>
                  <span class="exempt-action-hint">{exemptActionText()}</span>
                {/if}
              </div>
              <details><summary>Show me how</summary>{#if manualSteps(rule.manual_from_check).length > 0}<ol>{#each manualSteps(rule.manual_from_check) as step, index (`${rule.id}-${index}`)}<li>{step}</li>{/each}</ol>{:else}<p>Fix steps for this check are not available yet.</p>{/if}</details>
            </div>
          </Card>
        {/each}
      </div>
    </section>
  {/if}

  <section class="section-block" aria-label="Health checks by category">
    <div class="section-heading"><div><p class="eyebrow">All checks</p><h2>Health checks</h2></div></div>
    <div class="category-list">
      {#each categories as category (category.id)}
        <details class="health-category">
          <summary><span>{category.title}</span><span class="category-count">{rulesFor(category.id).length}</span></summary>
          {#if rulesFor(category.id).length > 0}
            <ul class="health-rule-list">
              {#each rulesFor(category.id) as rule (rule.id)}
                {@const label = statusLabelWithCode(rule)}
                <li>
                  <div class="pill-row">
                    <span data-status-code={label.code}><StatusPill tone={statusTone(rule)}>{label.label}</StatusPill></span>
                    {#if (rule.exemptions?.length ?? 0) > 0}
                      <StatusPill tone="info">Exempt</StatusPill>
                    {/if}
                  </div>
                  <div class="rule-main">
                    <span class="rule-name">{rule.plain_title}</span>
                    {#if (rule.exemptions?.length ?? 0) > 0}
                      {#each rule.exemptions ?? [] as ex (ex.id)}
                        <span class="rule-exempt-note">
                          Exempt ({formatExemptionScope(ex)}): {ex.reason} · by {ex.created_by}, expires {formatDate(ex.expires_at)}
                        </span>
                      {/each}
                    {/if}
                  </div>
                  <div class="rule-actions">
                    <span class="muted">{affectedCount(rule)} affected</span>
                    {#if isOwner && (rule.status === 'failing' || rule.status === 'warning')}
                      <Button variant="secondary" title="Record a temporary exemption that hides this failing check for a chosen time." onclick={() => openExemptModal(rule)}>Record exemption</Button>
                      <span class="exempt-action-hint">{exemptActionText()}</span>
                    {/if}
                  </div>
                </li>
              {/each}
            </ul>
          {:else}<p class="muted category-empty">No checks in this category yet.</p>{/if}
        </details>
      {/each}
    </div>
  </section>

  {#if activeExemptions.length > 0}
    <section class="section-block" aria-labelledby="accepted-risks-title">
      <div class="section-heading">
        <div>
          <p class="eyebrow">Risk register</p>
          <h2 id="accepted-risks-title">
            Accepted risks ({activeExemptions.length})
            <InfoTip text="Time bounded exemptions approved by the Ruru owner. Exempted gaps remain counted in the health score and never appear as passing." />
          </h2>
        </div>
      </div>
      <Card>
        <p class="muted exempt-register-note">
          The health score still counts every exempted gap until the underlying check passes. Exemptions expire automatically within 90 days.
        </p>
        <table class="formula-table">
          <caption class="visually-hidden">Active health risk exemptions</caption>
          <thead>
            <tr>
              <th>Check</th>
              <th>Scope</th>
              <th>Reason</th>
              <th>Approved by</th>
              <th>Expires</th>
              {#if isOwner}<th>Action</th>{/if}
            </tr>
          </thead>
          <tbody>
            {#each activeExemptions as ex (ex.id)}
              <tr>
                <td><strong>{ex.rule_title || ruleTitle(ex.rule_id)}</strong></td>
                <td>{formatExemptionScope(ex)}</td>
                <td>
                  <div>{ex.reason}</div>
                  {#if ex.compensating_control}
                    <div class="muted">Safeguard: {ex.compensating_control}</div>
                  {/if}
                </td>
                <td>{ex.created_by}</td>
                <td>{formatDate(ex.expires_at)}</td>
                {#if isOwner}
                  <td>
                    <Button
                      variant="secondary"
                      loading={revokingId === ex.id}
                      onclick={() => void handleRevokeExemption(ex)}
                    >
                      End exemption
                    </Button>
                  </td>
                {/if}
              </tr>
            {/each}
          </tbody>
        </table>
      </Card>
    </section>
  {/if}

  <Card><section class="health-coverage" aria-label="Health check coverage"><p>{coverageLine}</p>{#if report.coverage.planned > 0}<p>{report.coverage.planned} planned checks are coming soon.</p>{/if}</section></Card>
{:else}
  <PageHeader title="Business health" detail="A clear view of computer health checks." {help} />
  <Card><EmptyState title="Health data not available" detail="No health report has been generated yet. Computers may not have reported their checks.">{#snippet action()}<Button onclick={() => void load()}>Try again</Button>{/snippet}</EmptyState></Card>
{/if}

<Modal open={exemptRule !== null} title="Record risk exemption" onclose={closeExemptModal}>
  {#if exemptRule}
    <form class="exempt-form" onsubmit={submitExemption}>
      <p class="muted">
        Record a temporary exemption for <strong>{exemptRule.plain_title}</strong>. The health score still counts this gap until it is fixed, and permanent exemptions are not allowed.
      </p>
      {#if exemptErr}
        <div class="exempt-error" role="alert">{exemptErr}</div>
      {/if}

      {#if availableClients.length > 1 && !selectedClientId}
        <div class="exempt-field">
          <label for="exempt-client">
            Client
            <InfoTip text="The Client organisation whose computers this temporary risk acceptance applies to." />
          </label>
          <Select
            id="exempt-client"
            label="Client"
            options={availableClients.map((c) => ({ value: c.id, label: c.name }))}
            bind:value={exemptClientId}
            onchange={() => {
              const firstDev = devices.find((d) => d.tenant_id === exemptClientId);
              exemptDeviceId = firstDev?.id ?? '';
              if (!exemptDeviceId) exemptScope = 'client';
            }}
            help="The Client organisation whose computers this temporary risk acceptance applies to."
          />
        </div>
      {/if}

      <div class="exempt-field">
        <label for="exempt-scope">
          Applies to
          <InfoTip text="Choose whether this exemption covers 1 specific computer or every computer in the selected Client." />
        </label>
          <Select
            id="exempt-scope"
            label="Applies to"
            options={[
              { value: 'device', label: 'Single computer' },
              { value: 'client', label: 'All computers in Client' },
            ]}
          bind:value={exemptScope}
          help="Choose whether this exemption covers 1 specific computer or every computer in the selected Client."
        />
      </div>

      {#if exemptScope === 'device'}
        <div class="exempt-field">
          <label for="exempt-device">
            Computer
            <InfoTip text="Select the specific computer where this check cannot yet be remediated." />
          </label>
          <Select
            id="exempt-device"
            label="Computer"
            options={devicesInExemptClient.map((dev) => ({ value: dev.id, label: dev.hostname }))}
            bind:value={exemptDeviceId}
            required
            help="Select the specific computer where this check cannot yet be remediated."
          />
        </div>
      {/if}

      <div class="exempt-field">
        <label for="exempt-days">
          Expires after
          <InfoTip text="Maximum 90 days. When an exemption expires, it drops off the accepted risks list automatically." />
        </label>
        <Select
          id="exempt-days"
          label="Expires after"
          options={[
            { value: '7', label: '7 days' },
            { value: '14', label: '14 days' },
            { value: '30', label: '30 days (recommended)' },
            { value: '60', label: '60 days' },
            { value: '90', label: '90 days (maximum)' },
          ]}
          bind:value={exemptDays}
          help="Maximum 90 days. When an exemption expires, it drops off the accepted risks list automatically."
        />
      </div>

      <div class="exempt-field">
        <label for="exempt-reason">
          Reason (at least 20 characters)
          <InfoTip text="Explain why this gap cannot be fixed right now. Shown next to the check and recorded in the audit log." />
        </label>
        <Textarea
          id="exempt-reason"
          rows={3}
          maxlength={1000}
          minlength={20}
          required
          bind:value={exemptReason}
          placeholder="For example: Vendor software on this server requires firewall rule testing during the scheduled maintenance window."
          help="Explain why this gap cannot be fixed right now. Shown next to the check and recorded in the audit log."
        />
        <span class="muted exempt-counter">{exemptReason.trim().length} / 20 minimum characters</span>
      </div>

      <div class="exempt-field">
        <label for="exempt-control">
          Safeguard in place (optional)
          <InfoTip text="Optional compensating control reducing risk until the check is fixed, such as an isolated VLAN or restricted admin access." />
        </label>
        <Input
          id="exempt-control"
          label="Safeguard in place (optional)"
          type="text"
          maxlength={1000}
          bind:value={exemptControl}
          placeholder="Optional safeguard while exempted"
          help="Optional compensating control reducing risk until the check is fixed, such as an isolated VLAN or restricted admin access."
        />
      </div>

      <div class="exempt-modal-actions">
        <Button variant="secondary" onclick={closeExemptModal} disabled={exemptSaving}>Cancel</Button>
        <Button type="submit" loading={exemptSaving}>
          {exemptSaving ? 'Approving...' : 'Approve exemption with passkey'}
        </Button>
      </div>
    </form>
  {/if}
</Modal>

<style>
  .health-header { display: flex; justify-content: space-between; align-items: center; gap: var(--glass-space-10); padding: var(--glass-space-3) var(--glass-space-1); }
  .health-copy { max-width: 680px; }
  .health-copy h2 { margin: var(--glass-space-1) 0 var(--glass-space-3); font-size: clamp(24px, 3vw, 32px); line-height: 1.2; letter-spacing: -.03em; color: var(--glass-text-primary); }
  .eyebrow { margin: 0 0 var(--glass-space-1); color: var(--glass-text-muted); font-size: var(--glass-type-xs); font-weight: var(--glass-weight-semibold); letter-spacing: .06em; text-transform: uppercase; }
  .muted { color: var(--glass-text-muted); }
  .pill-row { display: flex; flex-wrap: wrap; align-items: center; gap: var(--glass-space-2); }
  .score-ring { --ring: var(--glass-aurora-teal); width: 164px; height: 164px; flex: 0 0 auto; display: grid; place-items: center; border-radius: 50%; background: conic-gradient(var(--ring) calc(var(--score) * 1%), var(--glass-surface-fill-dense) 0); }
  .score-ring__center { width: 136px; height: 136px; display: grid; align-content: center; justify-items: center; gap: 2px; border-radius: 50%; background: var(--glass-surface-solid); color: var(--glass-text-primary); }
  .score-ring__center strong { font-size: 42px; line-height: 1; }.score-ring__center span { color: var(--glass-text-muted); font-size: var(--glass-type-xs); }
  .score-ring--empty { --ring: var(--glass-border-subtle); }.score-ring--empty strong { font-size: 19px; }
  .score-hint { margin-top: var(--glass-space-4); color: var(--glass-text-secondary); }.score-hint summary, details summary { cursor: pointer; font-weight: var(--glass-weight-semibold); }.score-hint p { max-width: 620px; }
  .formula-table { width: 100%; border-collapse: collapse; font-size: var(--glass-type-base); }.formula-table th, .formula-table td { padding: var(--glass-space-2) var(--glass-space-3); text-align: left; border-bottom: 1px solid var(--glass-border-subtle); vertical-align: top; }
  .section-block { margin-top: var(--glass-space-10); }.section-heading { margin-bottom: var(--glass-space-3); }.section-heading h2 { margin: 0; font-size: var(--glass-type-2xl); letter-spacing: -.02em; color: var(--glass-text-primary); }
  .health-rule-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 290px), 1fr)); gap: var(--glass-space-4); }
  .card-actions { display: flex; flex-wrap: wrap; gap: var(--glass-space-2); margin-top: var(--glass-space-3); }
  .exempt-callout { margin-top: var(--glass-space-2); padding: var(--glass-space-2) var(--glass-space-3); border-radius: var(--glass-radius-sm); background: var(--glass-surface-fill-dense); font-size: var(--glass-type-base); color: var(--glass-text-primary); display: grid; gap: var(--glass-space-1); }
  .exempt-callout__item {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-1);
    padding: var(--glass-space-2) var(--glass-space-3);
    margin-top: var(--glass-space-2);
    border-radius: var(--glass-radius-sm);
    background: var(--glass-surface-fill);
  }
  .exempt-callout__meta { color: var(--glass-text-muted); font-size: var(--glass-type-xs); margin-top: var(--glass-space-1); }
  .exempt-action-hint { flex-basis: 100%; text-align: right; font-size: var(--glass-type-xs); color: var(--glass-text-muted); }
  .category-list { border: 1px solid var(--glass-border-subtle); border-radius: var(--glass-radius-md); background: var(--glass-surface-solid); }
  .health-category + .health-category { border-top: 1px solid var(--glass-border-subtle); }
  .health-category > summary { display: flex; justify-content: space-between; align-items: center; padding: var(--glass-space-4); cursor: pointer; font-weight: var(--glass-weight-semibold); color: var(--glass-text-primary); }
  .category-count { min-width: 28px; padding: var(--glass-space-0_5) var(--glass-space-2); border-radius: var(--glass-radius-full); background: var(--glass-surface-fill-dense); color: var(--glass-text-muted); text-align: center; font-size: var(--glass-type-xs); }
  .health-rule-list { display: grid; gap: var(--glass-space-2); margin: 0; padding: 0 var(--glass-space-4) var(--glass-space-4); list-style: none; }
  .health-rule-list li { display: grid; grid-template-columns: max-content minmax(200px, 1fr) minmax(0, max-content); align-items: center; gap: var(--glass-space-3); padding-top: var(--glass-space-2); }
  .rule-main { display: grid; gap: var(--glass-space-0_5); }
  .rule-name { font-weight: var(--glass-weight-semibold); color: var(--glass-text-primary); }
  .rule-exempt-note { font-size: var(--glass-type-xs); color: var(--glass-text-muted); }
  .rule-actions { display: flex; flex-wrap: wrap; align-items: center; justify-content: flex-end; gap: var(--glass-space-2); max-width: 460px; }
  .category-empty { margin: 0; padding: 0 var(--glass-space-4) var(--glass-space-4); }
  .exempt-register-note { margin: 0 0 var(--glass-space-3); }
  .exempt-form { display: grid; gap: var(--glass-space-3); }
  .exempt-field { display: grid; gap: var(--glass-space-1); }
  .exempt-field label { font-weight: var(--glass-weight-semibold); font-size: var(--glass-type-base); color: var(--glass-text-primary); }
  .exempt-counter { font-size: var(--glass-type-xs); color: var(--glass-text-muted); }
  .exempt-error { padding: var(--glass-space-2) var(--glass-space-3); border-radius: var(--glass-radius-sm); background: var(--glass-status-danger-bg); color: var(--glass-status-danger); font-size: var(--glass-type-base); }
  .exempt-modal-actions { display: flex; justify-content: flex-end; gap: var(--glass-space-2); margin-top: var(--glass-space-1); }
  .health-coverage { padding: var(--glass-space-1) var(--glass-space-1); color: var(--glass-text-secondary); }.health-coverage p { margin: var(--glass-space-1) 0; }
  @media (max-width: 680px) { .health-header { align-items: flex-start; flex-direction: column-reverse; }.score-ring { width: 136px; height: 136px; }.score-ring__center { width: 112px; height: 112px; }.health-rule-list li { grid-template-columns: 1fr; gap: var(--glass-space-1); } }
</style>

{#if activeFixModal}
  <SignedCommandModal
    clientId={activeFixModal.clientId}
    action="firewall.enable"
    actionLabel="Turn Windows Firewall on"
    targetIds={activeFixModal.targetIds}
    targetNames={activeFixModal.targetNames}
    onClose={() => { activeFixModal = null; }}
    onCompleted={() => { void load(); }}
  />
{/if}
