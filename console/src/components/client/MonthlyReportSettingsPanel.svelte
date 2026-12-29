<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { ruruApi, type ApiMonthlyReportSettings, type ApiClientRecipient, type ApiMonthlyReportSnapshot } from '../../lib/api';
  import { Button, Card, Input, Select, Toggle, InfoTip, Modal } from '../../lib/ui';
  import type { AuthMeResponse } from '../../lib/api';

  interface Props {
    clientId: string;
    currentAdmin: AuthMeResponse['admin'] | null;
    onSaved: () => Promise<void>;
    initialSettings: ApiMonthlyReportSettings | null;
  }

  let { clientId, currentAdmin, onSaved, initialSettings }: Props = $props();

  const canManage = $derived(
    currentAdmin?.role === 'owner' || currentAdmin?.role === 'msp_admin' || currentAdmin?.role === 'client_admin'
  );

  let settings = $state<ApiMonthlyReportSettings | null>(null);
  let recipients = $state<ApiClientRecipient[]>([]);
  let loading = $state(true);
  let saving = $state(false);
  let err = $state('');
  let saveErr = $state('');
  let saveSuccess = $state('');
  let dayOfMonthStr = $state('1');
  let generating = $state(false);
  let generateErr = $state('');
  let generatedSnapshot = $state<ApiMonthlyReportSnapshot | null>(null);
  let showGenerateModal = $state(false);

  $effect(() => {
    if (settings) {
      dayOfMonthStr = String(settings.day_of_month);
    }
  });

  $effect(() => {
    if (settings) {
      const val = parseInt(dayOfMonthStr, 10);
      if (!isNaN(val) && val >= 1 && val <= 28) {
        settings = { ...settings, day_of_month: val };
      }
    }
  });

  async function loadData(): Promise<void> {
    loading = true;
    err = '';
    try {
      const [settingsRes, recipientsRes] = await Promise.all([
        ruruApi.getMonthlyReportSettings(clientId),
        ruruApi.listClientRecipients(clientId),
      ]);
      settings = settingsRes;
      recipients = recipientsRes.recipients ?? [];
    } catch (e) {
      err = e instanceof Error ? e.message : 'Failed to load monthly report settings.';
    } finally {
      loading = false;
    }
  }

  async function handleSave(): Promise<void> {
    if (!canManage || !settings) return;
    saving = true;
    saveErr = '';
    saveSuccess = '';
    try {
      await ruruApi.updateMonthlyReportSettings(clientId, {
        enabled: settings.enabled,
        cadence: settings.cadence,
        day_of_month: settings.day_of_month,
        detail_level: settings.detail_level,
        recipient_ids: settings.recipient_ids,
        msp_branding_override: settings.msp_branding_override,
      });
      saveSuccess = 'Monthly report settings saved.';
      await onSaved();
      await loadData();
    } catch (e) {
      saveErr = e instanceof Error ? e.message : 'Could not save settings.';
    } finally {
      saving = false;
    }
  }

  async function handleGenerateInterim(): Promise<void> {
    if (!canManage || !settings?.enabled) return;
    generating = true;
    generateErr = '';
    generatedSnapshot = null;
    try {
      const snapshot = await ruruApi.generateMonthlyInterimReport(clientId);
      generatedSnapshot = snapshot;
      showGenerateModal = true;
    } catch (e) {
      generateErr = e instanceof Error ? e.message : 'Could not generate interim report.';
    } finally {
      generating = false;
    }
  }

  $effect(() => {
    if (initialSettings) {
      settings = initialSettings;
    }
    loadData();
  });
</script>

<Card heading="Monthly compliance report" subheading="Configure the compliance report for your Company. Choose a weekly or monthly cadence. Weekly runs every Monday covering the previous 7 days. Monthly runs on the selected day covering the previous calendar month.">
  {#if saveSuccess}
    <div class="glass-notice glass-notice--success" role="status" style="margin-bottom: var(--glass-space-3);">{saveSuccess}</div>
  {/if}
  {#if saveErr}
    <div class="glass-notice glass-notice--warning" role="alert" style="margin-bottom: var(--glass-space-3);">{saveErr}</div>
  {/if}
  {#if err}
    <div class="glass-notice glass-notice--warning" role="alert" style="margin-bottom: var(--glass-space-3);">{err}</div>
  {/if}

  {#if loading}
    <div class="glass-text-secondary" role="status">Loading settings...</div>
  {:else if settings}
    <form onsubmit={(e) => { e.preventDefault(); handleSave(); }} class="glass-form">
      <div class="glass-form-row">
        <span class="glass-field__label">
          <label for="monthly-report-enabled">Status</label>
        </span>
        <Toggle
          id="monthly-report-enabled"
          label="Enabled"
          bind:checked={settings.enabled}
          disabled={!canManage || saving}
        />
        <InfoTip text="Enable or disable the compliance report for your Company." />
      </div>

      <div class="glass-form-row">
        <Select
          id="cadence"
          label="Report cadence"
          options={[
            { value: 'monthly', label: 'Monthly (first day of month)' },
            { value: 'weekly', label: 'Weekly (every Monday)' },
          ]}
          bind:value={settings.cadence}
          disabled={!canManage || saving}
        />
      </div>

      {#if settings.cadence === 'monthly'}
        <div class="glass-form-row">
          <Input
            id="day-of-month"
            label="Day of month"
            type="number"
            min="1"
            max="28"
            bind:value={dayOfMonthStr}
            disabled={!canManage || saving}
            required
            help="Day of the month when the report is generated (1-28)."
          />
        </div>
      {:else}
        <div class="glass-form-row">
          <span class="glass-field__label">
            <span>Day of month</span>
          </span>
          <span class="glass-text-muted">Not used for weekly cadence (runs every Monday)</span>
        </div>
      {/if}

      <div class="glass-form-row">
        <Select
          id="detail-level"
          label="Detail level"
          options={[
            { value: 'executive', label: 'Executive summary' },
            { value: 'technical', label: 'Technical detail' },
          ]}
          bind:value={settings.detail_level}
          disabled={!canManage || saving}
        />
      </div>

      <div class="glass-form-row">
        <span class="glass-field__label">
          <span id="recipients-label">Recipients</span>
        </span>
        <div class="glass-checkbox-group" aria-labelledby="recipients-label">
          {#each recipients as rec (rec.id)}
            <label class="glass-checkbox-label">
              <input
                type="checkbox"
                checked={settings?.recipient_ids?.includes(rec.id) ?? false}
                onchange={(e: Event) => {
                  const target = e.target as HTMLInputElement;
                  const ids = [...(settings?.recipient_ids ?? [])];
                  if (target.checked) {
                    ids.push(rec.id);
                  } else {
                    const idx = ids.indexOf(rec.id);
                    if (idx >= 0) ids.splice(idx, 1);
                  }
                  if (settings) settings = { ...settings, recipient_ids: ids };
                }}
                disabled={!canManage || saving}
              />
              <span>{rec.name} &lt;{rec.email}&gt;</span>
            </label>
          {/each}
          {#if recipients.length === 0}
            <span class="glass-text-muted">No recipients configured. <a href="#/clients/{clientId}/settings?tab=recipients">Add recipients first</a>.</span>
          {/if}
        </div>
        <InfoTip text="Select which recipients should receive the report. Recipients are managed in the Alerts and reports tab." />
      </div>

      <div class="glass-form-row">
        <span class="glass-field__label">
          <label for="monthly-report-client-branding">Use Company branding</label>
        </span>
        <Toggle
          id="monthly-report-client-branding"
          label="Use Company branding"
          bind:checked={settings.msp_branding_override}
          disabled={!canManage || saving}
        />
        <InfoTip text="When enabled, the report uses your Company's branding (logo, colours) instead of the MSP's branding." />
      </div>

      <div class="glass-action-row" style="margin-top: var(--glass-space-4); padding-top: var(--glass-space-4); border-top: 1px solid rgba(255,255,255,0.08);">
        <Button type="submit" loading={saving} disabled={!canManage}>
          {saving ? 'Saving...' : 'Save settings'}
        </Button>
        {#if canManage && settings.enabled}
          <Button variant="secondary" loading={generating} onclick={handleGenerateInterim} disabled={generating}>
            {generating ? 'Generating...' : 'Generate now'}
          </Button>
        {/if}
      </div>
    </form>
  {/if}
</Card>

{#if showGenerateModal && generatedSnapshot}
  <Modal title="Interim report generated" open={showGenerateModal} onclose={() => { showGenerateModal = false; generatedSnapshot = null; }}>
    <p>Interim report generated for the period <strong>{new Date(generatedSnapshot.period_start).toLocaleDateString()}</strong> to <strong>{new Date(generatedSnapshot.period_end).toLocaleDateString()}</strong>.</p>
    <p class="glass-text-muted">This report is marked as interim and does not replace the scheduled snapshot.</p>
    <div class="glass-action-row" style="margin-top: var(--glass-space-4); justify-content: flex-end;">
      <Button variant="secondary" onclick={() => { showGenerateModal = false; generatedSnapshot = null; }}>Close</Button>
      <Button variant="primary" onclick={() => {
        const url = `/api/v1/clients/${clientId}/reports/monthly/snapshots/${generatedSnapshot!.id}`;
        window.open(url, '_blank');
        showGenerateModal = false;
        generatedSnapshot = null;
      }}>
        Download PDF
      </Button>
    </div>
  </Modal>
{/if}

{#if generateErr}
  <div class="glass-notice glass-notice--warning" role="alert" style="margin-top: var(--glass-space-3);">{generateErr}</div>
{/if}

<style>
  .glass-form {
    display: grid;
    gap: var(--glass-space-4);
  }
  .glass-form-row {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: var(--glass-space-3) var(--glass-space-4);
    align-items: center;
  }
  .glass-field__label {
    display: flex;
    align-items: center;
    gap: var(--glass-space-2);
    font-size: var(--glass-type-sm);
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-secondary);
  }
  .glass-field__label label {
    margin: 0;
  }
  .glass-text-secondary { color: var(--glass-text-secondary); font-size: var(--glass-type-sm); }
  .glass-text-muted { color: var(--glass-text-muted); font-size: var(--glass-type-sm); }

  .glass-checkbox-group {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-2);
    grid-column: 2;
  }
  .glass-checkbox-label {
    display: flex;
    align-items: center;
    gap: var(--glass-space-2);
    font-size: var(--glass-type-base);
    cursor: pointer;
  }
  .glass-checkbox-label input[type="checkbox"] {
    width: 16px;
    height: 16px;
    accent-color: var(--glass-aurora-teal);
  }

  .glass-action-row {
    display: flex;
    gap: var(--glass-space-3);
    align-items: center;
    flex-wrap: wrap;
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
</style>