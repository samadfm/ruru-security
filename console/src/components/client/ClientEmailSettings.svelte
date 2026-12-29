<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { ruruApi, type ApiClientEmailSettings, type ApiSMTPSettings } from '../../lib/api';
  import { Button, Card, Input, InfoTip } from '../../lib/ui';
  import type { AuthMeResponse } from '../../lib/api';

  interface Props {
    clientId: string;
    currentAdmin: AuthMeResponse['admin'] | null;
    onSaved: () => Promise<void>;
    clientEmailSettings?: ApiClientEmailSettings;
  }

  let { clientId, currentAdmin, onSaved, clientEmailSettings }: Props = $props();

  const canManage = $derived(
    currentAdmin?.role === 'owner' || currentAdmin?.role === 'msp_admin' || currentAdmin?.role === 'client_admin'
  );

  let emailSettings = $state<ApiClientEmailSettings | null>(null);
  let mspSmtpSettings = $state<ApiSMTPSettings | null>(null);
  let loading = $state(true);
  let err = $state('');

  let displayName = $state('');
  let replyTo = $state('');
  let saving = $state(false);
  let notice = $state('');
  let saveErr = $state('');

  async function loadData(): Promise<void> {
    loading = true;
    err = '';
    try {
      const [emailRes, smtpRes] = await Promise.all([
        ruruApi.getClientEmailSettings(clientId),
        ruruApi.getSMTP().catch(() => null),
      ]);
      emailSettings = emailRes;
      mspSmtpSettings = smtpRes;
      displayName = emailRes.display_name || '';
      replyTo = emailRes.reply_to || '';
    } catch (e) {
      err = e instanceof Error ? e.message : 'Failed to load email settings.';
    } finally {
      loading = false;
    }
  }

  function validateEmail(email: string): boolean {
    if (!email) return true;
    const re = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    return re.test(email);
  }

  async function handleSave(e: SubmitEvent): Promise<void> {
    e.preventDefault();
    if (!canManage) return;

    const errors: string[] = [];
    if (displayName.length > 128) errors.push('Display name must be at most 128 characters.');
    if (replyTo.length > 254) errors.push('Reply-To address must be at most 254 characters.');
    if (replyTo && !validateEmail(replyTo)) errors.push('Reply-To must be a valid email address.');

    if (errors.length > 0) {
      saveErr = errors.join(' ');
      return;
    }

    saving = true;
    saveErr = '';
    notice = '';

    try {
      await ruruApi.saveClientEmailSettings(clientId, {
        display_name: displayName.trim(),
        reply_to: replyTo.trim(),
      });
      notice = 'Email settings saved.';
      await onSaved();
      await loadData();
    } catch (e) {
      saveErr = e instanceof Error ? e.message : 'Could not save email settings.';
    } finally {
      saving = false;
    }
  }

  $effect(() => {
    loadData();
  });

  $effect(() => {
    if (clientEmailSettings) {
      emailSettings = clientEmailSettings;
      displayName = clientEmailSettings.display_name || '';
      replyTo = clientEmailSettings.reply_to || '';
    }
  });
</script>

<Card heading="Email identity">
  <p class="card-desc">How emails from Ruru appear for your Company. Uses the MSP mail server with your display name and Reply-To address.</p>

  {#if notice}
    <div class="glass-notice glass-notice--success" role="status">{notice}</div>
  {/if}
  {#if err}
    <div class="glass-notice glass-notice--warning" role="alert">{err}</div>
  {/if}

  {#if loading}
    <div class="glass-notice" role="status">Loading email settings...</div>
  {:else if emailSettings}
    <form onsubmit={handleSave} class="glass-form">
      <div class="glass-form-row">
        <Input
          id="email-display-name"
          label="Display name"
          tip="Name shown in the From line of emails for your Company, for example Acme IT for ClientCo."
          bind:value={displayName}
          disabled={!canManage || saving}
          maxlength={128}
        />
      </div>
      <div class="glass-form-row">
        <Input
          id="email-reply-to"
          label="Reply-To address"
          type="email"
          tip="Email address where replies from Client staff will go. If blank, uses the MSP From address."
          bind:value={replyTo}
          disabled={!canManage || saving}
          maxlength={254}
        />
      </div>

      {#if canManage}
        <div class="glass-action-row">
          <Button type="submit" loading={saving}>{saving ? 'Saving...' : 'Save Email identity'}</Button>
        </div>
      {/if}

      {#if saveErr}
        <div class="glass-notice glass-notice--warning" role="alert">{saveErr}</div>
      {/if}
    </form>

    <Card heading="MSP mail server (read only)">
      <p class="card-desc">The sending server and From address are configured by the installation owner. Only the owner can change them.</p>
      <div class="glass-read-only-stack">
        <div class="glass-read-only-field">
          <span class="glass-read-only-label">From name</span>
          <div class="glass-read-only-value">
            {emailSettings.effective_from_name || 'Ruru'}
            <InfoTip text="This is the MSP From name set by the installation owner." />
          </div>
        </div>
        <div class="glass-read-only-field">
          <span class="glass-read-only-label">From address</span>
          <div class="glass-read-only-value">
            {emailSettings.effective_from_address || 'Not configured'}
            <InfoTip text="This is the MSP From address. Only the installation owner can change it." />
          </div>
        </div>
        <div class="glass-read-only-field">
          <span class="glass-read-only-label">SMTP host</span>
          <div class="glass-read-only-value">
            {mspSmtpSettings?.host || 'Not configured'}
          </div>
        </div>
        <div class="glass-read-only-field">
          <span class="glass-read-only-label">SMTP port</span>
          <div class="glass-read-only-value">
            {mspSmtpSettings?.port ? String(mspSmtpSettings.port) : 'Not configured'}
          </div>
        </div>
        <div class="glass-read-only-field">
          <span class="glass-read-only-label">TLS mode</span>
          <div class="glass-read-only-value">
            {mspSmtpSettings?.tls_mode === 'starttls' ? 'STARTTLS (port 587)' : mspSmtpSettings?.tls_mode === 'implicit_tls' ? 'Implicit TLS (port 465)' : 'Not configured'}
          </div>
        </div>
      </div>
      <p class="owner-note">
        <InfoTip text="The From address is used as the envelope sender and appears in the email headers. Changing it requires owner approval and is audited." />
        Only the installation owner can change the MSP From address.
      </p>
    </Card>
  {/if}
</Card>

<style>
  .card-desc {
    color: var(--glass-text-secondary);
    margin-bottom: var(--glass-space-4);
    font-size: var(--glass-type-sm);
  }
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
  .glass-action-row {
    display: flex;
    gap: var(--glass-space-3);
    align-items: center;
    flex-wrap: wrap;
    margin-top: var(--glass-space-4);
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
  .glass-read-only-stack {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-4);
  }
  .glass-read-only-field {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-1);
  }
  .glass-read-only-label {
    font-size: var(--glass-type-xs);
    font-weight: var(--glass-weight-semibold);
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--glass-text-muted);
  }
  .glass-read-only-value {
    padding: var(--glass-space-2) var(--glass-space-3);
    background: var(--glass-surface-fill-dense);
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    border-radius: var(--glass-radius-sm);
    font-size: var(--glass-type-sm);
    color: var(--glass-text-primary);
    display: flex;
    align-items: center;
    gap: var(--glass-space-2);
  }
  .owner-note {
    margin-top: var(--glass-space-3);
    font-size: var(--glass-type-sm);
    color: var(--glass-text-secondary);
    display: flex;
    align-items: center;
    gap: var(--glass-space-2);
  }
</style>
