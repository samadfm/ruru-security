<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import RuruLogo from '../lib/RuruLogo.svelte';
  import { Button, Tabs, PageHeader, Input, InfoTip } from '../lib/ui';
  import { ruruApi, type ApiHomeCustomer, type ApiDevice, type ApiSoftwareSummary, getBrowserPasskeyAssertion, performHomePasskeyStepUp } from '../lib/api';

  interface Props {
    customerName: string;
    onSignOut: () => void;
  }

  let { customerName, onSignOut }: Props = $props();

  type PortalTab = 'devices' | 'vault' | 'web-rules' | 'subscription' | 'update-uninstall';
  let activeTab = $state<PortalTab>('devices');

  let customer = $state<ApiHomeCustomer | null>(null);
  let devices = $state<ApiDevice[]>([]);
  let loading = $state(true);
  let error = $state('');

  // Sign-in state
  let showSignIn = $state(false);
  let signInEmail = $state('');
  let signInPassword = $state('');
  let signInTOTPCode = $state('');
  let signInError = $state('');
  let signInBusy = $state(false);
  let signInMethod = $state<'passkey' | 'password-totp'>('passkey');

  let busy = $state(false);
  let updating = $state<Record<string, boolean>>({});
  let uninstalling = $state<Record<string, boolean>>({});
  let removingFor = $state<{ id: string; hostname: string; software: ApiSoftwareSummary[] } | null>(null);
  let appToRemoveName = $state('');
  let resultMsg = $state('');
  let resultType = $state<'ok' | 'warn'>('ok');

  function setResult(msg: string, type: 'ok' | 'warn' = 'ok'): void {
    resultMsg = msg;
    resultType = type;
  }
  function clearResult(): void {
    resultMsg = '';
  }

  async function loadData(): Promise<void> {
    loading = true;
    error = '';
    try {
      const [custRes, devRes] = await Promise.all([
        ruruApi.homePortalGetCustomer(),
        ruruApi.homePortalListDevices(),
      ]);
      customer = custRes;
      devices = devRes.devices ?? [];
      showSignIn = false;
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to load account data.';
      // If 401, show sign-in form
      if (err instanceof Error && err.message.includes('401')) {
        showSignIn = true;
      }
    } finally {
      loading = false;
    }
  }

  async function handlePasskeySignIn(e: Event): Promise<void> {
    e.preventDefault();
    signInError = '';
    signInBusy = true;
    try {
      const begin = await ruruApi.homeAuthLoginBegin(signInEmail.trim());
      const assertion = await getBrowserPasskeyAssertion(begin.challenge);
      await ruruApi.homeAuthLoginComplete({
        challenge_id: begin.challenge_id,
        email: signInEmail.trim(),
        password: signInPassword || undefined,
        assertion,
      });
      signInPassword = '';
      await loadData();
    } catch (err) {
      signInError = err instanceof Error ? err.message : 'Passkey sign in failed.';
    } finally {
      signInBusy = false;
    }
  }

  async function handlePasswordTOTPSignIn(e: Event): Promise<void> {
    e.preventDefault();
    signInError = '';
    signInBusy = true;
    try {
      await ruruApi.homeAuthPasswordTOTPLogin({
        email: signInEmail.trim(),
        password: signInPassword,
        totp_code: signInTOTPCode.trim(),
      });
      signInPassword = '';
      signInTOTPCode = '';
      await loadData();
    } catch (err) {
      signInError = err instanceof Error ? err.message : 'Password and authenticator sign in failed.';
    } finally {
      signInBusy = false;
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

  function licenceStatusBadge(status: string): string {
    switch (status) {
      case 'active': return 'badge badge-ok';
      case 'trial': return 'badge badge-warn';
      case 'expired': return 'badge badge-danger';
      case 'cancelled': return 'badge badge-muted';
      default: return 'badge badge-muted';
    }
  }

  function deviceStatusBadge(online: boolean): string {
    return online ? 'badge badge-ok' : 'badge badge-muted';
  }

  function isWindowsDevice(dev: ApiDevice): boolean {
    return !!dev.os_name && dev.os_name.toLowerCase().includes('windows');
  }

  function pendingUpdates(dev: ApiDevice): { kb: string; title: string; severity: string }[] {
    return (dev.pending_update_items ?? []).filter((u) => u.kb && u.kb.trim() !== '');
  }

  function openRemoveApp(dev: ApiDevice): void {
    clearResult();
    removingFor = { id: dev.id, hostname: dev.hostname, software: dev.software ?? [] };
    appToRemoveName = '';
  }
  function closeRemoveApp(): void {
    clearResult();
    removingFor = null;
    appToRemoveName = '';
  }
  function selectedAppToRemove(): ApiSoftwareSummary | null {
    if (!removingFor) {
      return null;
    }
    return (removingFor.software.find((a) => a.name === appToRemoveName) ?? null);
  }

  async function handleUpdateWindows(dev: ApiDevice): Promise<void> {
    clearResult();
    if (!isWindowsDevice(dev)) {
      setResult('Windows Update is only available on Windows computers.', 'warn');
      return;
    }
    const pending = pendingUpdates(dev);
    if (pending.length === 0) {
      setResult('No pending Windows updates on this computer.', 'ok');
      return;
    }
    const first = pending[0];
    if (!first) {
      setResult('No pending Windows updates on this computer.', 'ok');
      return;
    }
    const extra = pending.length > 1 ? ` and ${pending.length - 1} more` : '';
    if (!confirm(`Install Windows update ${first.kb} ("${first.title}")${extra} on "${dev.hostname}"? The computer may restart.`)) {
      return;
    }
    busy = true;
    updating[dev.id] = true;
    try {
      const stepup = await performHomePasskeyStepUp('home.windows_update.install', {
        tenant_id: customer?.id ?? '',
        device_id: dev.id,
        kb: first.kb.trim().toUpperCase(),
        target_count: 1,
        target_ids: [dev.id],
      });
      await ruruApi.homePortalUpdateWindows(dev.id, customer?.id ?? '', {
        kb: first.kb.trim().toUpperCase(),
        title: first.title,
        severity: first.severity,
        stepup,
      });
      setResult(`Installing ${first.kb} on "${dev.hostname}".`, 'ok');
    } catch (err) {
      setResult(err instanceof Error ? err.message : 'Failed to install Windows updates.', 'warn');
    } finally {
      busy = false;
      updating[dev.id] = false;
    }
  }

  async function handleRemoveApp(dev: ApiDevice): Promise<void> {
    clearResult();
    const app = selectedAppToRemove();
    if (!app) {
      setResult('Choose an app to remove.', 'warn');
      return;
    }
    if (!confirm(`Remove "${app.name}" (${app.version}) from "${dev.hostname}"?`)) {
      return;
    }
    busy = true;
    uninstalling[dev.id] = true;
    try {
      const stepup = await performHomePasskeyStepUp('home.software.uninstall', {
        tenant_id: customer?.id ?? '',
        device_id: dev.id,
        package_id: app.name.trim(),
        version: app.version.trim(),
        target_count: 1,
        target_ids: [dev.id],
      });
      await ruruApi.homePortalRemoveApp(dev.id, customer?.id ?? '', {
        package_id: app.name.trim(),
        version: app.version.trim(),
        stepup,
      });
      setResult(`Removing "${app.name}" from "${dev.hostname}".`, 'ok');
      closeRemoveApp();
    } catch (err) {
      setResult(err instanceof Error ? err.message : 'Failed to remove the app.', 'warn');
    } finally {
      busy = false;
      uninstalling[dev.id] = false;
    }
  }

  onMount(() => {
    loadData();
  });
</script>

<main class="portal-shell">
  <header class="portal-header">
    <div class="portal-brand">
      <RuruLogo size={32} />
      <div>
        <h1 class="portal-title">Ruru Security</h1>
        <p class="portal-subtitle">Family account</p>
      </div>
    </div>
    <div class="portal-user">
      <span>{customerName}</span>
      <Button variant="secondary" onclick={onSignOut}>Sign out</Button>
    </div>
  </header>

  {#if loading}
    <div class="portal-loading" aria-busy="true">
      <div class="spinner"></div>
      <p>Loading your account...</p>
    </div>
  {:else if showSignIn}
    <section class="card sign-in-card">
      <PageHeader title="Sign in to your family account" detail="Enter your email and authenticate with your passkey or password + authenticator." />
      {#if signInError}
        <div class="notice notice-warn" role="alert">{signInError}</div>
      {/if}

      <div class="sign-in-form">
        <div class="form-group">
          <Input
            id="signin-email"
            type="email"
            label="Email address"
            bind:value={signInEmail}
            placeholder="you@example.com"
            autocomplete="email"
            required
          />
        </div>

        <div class="sign-in-methods">
          <button
            type="button"
            class="method-btn {signInMethod === 'passkey' ? 'active' : ''}"
            onclick={() => { signInMethod = 'passkey'; signInError = ''; }}
          >
            Passkey
          </button>
          <button
            type="button"
            class="method-btn {signInMethod === 'password-totp' ? 'active' : ''}"
            onclick={() => { signInMethod = 'password-totp'; signInError = ''; }}
          >
            Password + Authenticator
          </button>
        </div>

        {#if signInMethod === 'passkey'}
          <Button variant="primary" class="full-width" onclick={handlePasskeySignIn} disabled={signInBusy || !signInEmail}>
            {signInBusy ? 'Signing in...' : 'Sign in with passkey'}
          </Button>
        {:else}
          <div class="form-group">
            <Input
              id="signin-password"
              type="password"
              label="Password"
              bind:value={signInPassword}
              autocomplete="current-password"
              required
            />
          </div>
          <div class="form-group">
            <Input
              id="signin-totp"
              type="text"
              label="Authenticator code"
              bind:value={signInTOTPCode}
              placeholder="6-digit code"
              autocomplete="one-time-code"
              maxlength={6}
              required
            />
          </div>
          <Button variant="primary" class="full-width" onclick={handlePasswordTOTPSignIn} disabled={signInBusy || !signInEmail || !signInPassword || !signInTOTPCode}>
            {signInBusy ? 'Signing in...' : 'Sign in'}
          </Button>
        {/if}
      </div>
    </section>
  {:else if error}
    <div class="notice notice-warn" role="alert">{error}</div>
  {:else if customer}
    <div class="portal-content">
      <Tabs
        tabs={[
          { id: 'devices', label: `Devices (${customer.device_count})` },
          { id: 'vault', label: 'Password vault' },
          { id: 'web-rules', label: 'Web filtering rules' },
          { id: 'subscription', label: 'Subscription' },
          { id: 'update-uninstall', label: 'Update and uninstall' },
        ]}
        active={activeTab}
        onchange={(id) => activeTab = id as PortalTab}
      />

      {#if activeTab === 'devices'}
        <section class="card">
          <PageHeader title="Devices" detail="Computers protected by your Ruru Security licence." />
          <InfoTip id="devices-actions-tip" text="Update Windows now installs pending Windows updates on the selected computer. Remove an app uninstalls an app you choose from the computer's installed software list. Both actions require passkey confirmation." />
          {#if devices.length === 0}
            <div class="notice">No devices enrolled yet. Install Ruru Security on your family computers to get started.</div>
          {:else}
            <table class="data-table">
              <thead>
                <tr>
                  <th>Device</th>
                  <th>Status</th>
                  <th>Security score</th>
                  <th>Last seen</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {#each devices as dev (dev.id)}
                  <tr>
                    <td>
                      <div><strong>{dev.hostname}</strong></div>
                      <div class="meta-line">{dev.os_name || 'Unknown OS'} {dev.os_version}</div>
                    </td>
                    <td><span class={deviceStatusBadge(dev.online)}>{dev.online ? 'Online' : 'Offline'}</span></td>
                    <td>{dev.posture_measured ? `${dev.posture_score}/100` : 'Not measured'}</td>
                    <td>{dev.last_seen ? formatRelativeTime(dev.last_seen) : 'Never'}</td>
                    <td>
                      <div class="device-actions">
                        {#if isWindowsDevice(dev)}
                          <Button
                            variant="secondary"
                            size="sm"
                            onclick={() => handleUpdateWindows(dev)}
                            disabled={busy || updating[dev.id]}
                          >
                            {updating[dev.id] ? 'Installing...' : 'Update Windows now'}
                          </Button>
                          <InfoTip id={`update-tip-${dev.id}`} text="Installs pending Windows updates on this computer. Requires passkey confirmation." label="Update Windows now" />
                        {:else}
                          <span class="meta-line">Not a Windows computer</span>
                        {/if}
                        <Button
                          variant="secondary"
                          size="sm"
                          onclick={() => openRemoveApp(dev)}
                          disabled={busy || uninstalling[dev.id] || (dev.software ?? []).length === 0}
                        >
                          {uninstalling[dev.id] ? 'Removing...' : 'Remove an app'}
                        </Button>
                        <InfoTip id={`remove-tip-${dev.id}`} text="Uninstalls an app you choose from the computer's installed software list. Requires passkey confirmation." label="Remove an app" />
                      </div>
                    </td>
                  </tr>
                  {#if removingFor && removingFor.id === dev.id}
                    <tr>
                      <td colspan="5">
                        <div class="remove-app-card">
                          <p>Choose an app to remove from <strong>{removingFor.hostname}</strong>:</p>
                          <select bind:value={appToRemoveName}>
                            <option value="">Select an app</option>
                            {#each removingFor.software as app, i (i)}
                              <option value={app.name}>{app.name} {app.version ? `(${app.version})` : ''}</option>
                            {/each}
                          </select>
                          {#if selectedAppToRemove()}
                            <div class="action-row">
                              <Button variant="secondary" onclick={closeRemoveApp}>Cancel</Button>
                              <Button variant="primary" onclick={() => handleRemoveApp(dev)} disabled={busy || uninstalling[dev.id]}>
                                Remove {selectedAppToRemove()!.name}
                              </Button>
                            </div>
                          {/if}
                        </div>
                      </td>
                    </tr>
                  {/if}
                {/each}
              </tbody>
            </table>
          {/if}
          {#if resultMsg}
            <div class={resultType === 'ok' ? 'notice notice-ok' : 'notice notice-warn'} role="status">{resultMsg}</div>
          {/if}
        </section>

      {:else if activeTab === 'vault'}
        <section class="card">
          <PageHeader title="Password vault" detail="Your family's passwords and secure notes." />
          <div class="notice">
            <strong>Password vault is not yet available in the Home edition web portal.</strong>
            Use the Ruru Security desktop app on your devices to access the vault.
          </div>
          <div class="action-row">
            <Button variant="secondary" onclick={() => window.open('#/vault', '_blank')}>
              Open vault in desktop app
            </Button>
          </div>
        </section>

      {:else if activeTab === 'web-rules'}
        <section class="card">
          <PageHeader title="Web filtering rules" detail="Web filtering rules for each Windows user account." />
          <div class="notice">
            <strong>Web filtering rules are managed from the Ruru Security desktop app.</strong>
            Open the app on a parent device to configure web categories per Windows user.
          </div>
          <div class="web-rules-info">
            <h4>What you can do in the desktop app:</h4>
            <ul>
              <li>Set web categories (Adult, Gambling, Social media, etc.) per Windows user</li>
              <li>Enable SafeSearch on search engines and video sites</li>
              <li>Block specific websites or allow exceptions</li>
              <li>View blocked website requests and approve them</li>
            </ul>
          </div>
        </section>

      {:else if activeTab === 'subscription'}
        <section class="card">
          <PageHeader title="Subscription" detail="Your Ruru Security licence details." />
          <div class="subscription-card">
            <div class="subscription-status">
              <span class={licenceStatusBadge(customer.licence_status)}>
                {customer.licence_status}
              </span>
            </div>
            <div class="subscription-details">
              <div class="detail-row">
                <strong>Product:</strong>
                <span>Ruru Security (Device + Internet Protection)</span>
              </div>
              <div class="detail-row">
                <strong>Devices covered:</strong>
                <span>Unlimited family devices</span>
              </div>
              {#if customer.licence_expires_at}
                <div class="detail-row">
                  <strong>Expires:</strong>
                  <span>{new Date(customer.licence_expires_at).toLocaleDateString()}</span>
                </div>
              {/if}
              {#if customer.subscription_provider}
                <div class="detail-row">
                  <strong>Provider:</strong>
                  <span>{customer.subscription_provider}</span>
                </div>
              {/if}
              {#if customer.subscription_reference && customer.subscription_provider !== 'manual' && customer.subscription_provider !== 'website'}
                <div class="detail-row">
                  <strong>Reference:</strong>
                  <code>{customer.subscription_reference}</code>
                </div>
              {/if}
            </div>
            <div class="action-row">
              <Button variant="secondary">Manage subscription</Button>
              <Button variant="primary">Upgrade</Button>
            </div>
          </div>
        </section>

      {:else if activeTab === 'update-uninstall'}
        <section class="card">
          <PageHeader title="Update and uninstall" detail="Keep the Ruru Security agent up to date or remove it from a Windows computer." />
          <div class="update-uninstall">
            <h3>Update the agent</h3>
            <ol>
              <li>Open the Ruru Security app from the Start menu.</li>
              <li>Go to Settings &gt; About.</li>
              <li>If a new version is available, click Check for updates and follow the prompts.</li>
            </ol>
            <p>The agent also checks for updates automatically and installs them when the computer is idle.</p>

            <h3>Uninstall on Windows</h3>
            <ol>
              <li>Open Settings on the Windows computer.</li>
              <li>Go to Apps &gt; Installed apps.</li>
              <li>Find Ruru Security, click the three dots next to it, then click Uninstall.</li>
              <li>Confirm the uninstall and restart the computer if asked.</li>
            </ol>

            <div class="action-row">
              <Button variant="secondary" onclick={() => window.open('#/download-agent', '_blank')}>
                Download agent installer
              </Button>
            </div>
          </div>
        </section>
      {/if}
  </div>
{/if}
</main>

<style>
  .portal-shell {
    min-height: 100vh;
    display: flex;
    flex-direction: column;
    background: var(--ui-neutral-50);
  }
  .portal-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: var(--ui-space-4) var(--ui-space-6);
    background: var(--ui-neutral-0);
    border-bottom: 1px solid var(--ui-neutral-200);
  }
  .portal-brand {
    display: flex;
    align-items: center;
    gap: var(--ui-space-3);
  }
  .portal-title {
    margin: 0;
    font-size: var(--ui-type-20);
    font-weight: 700;
    color: var(--ui-neutral-900);
  }
  .portal-subtitle {
    margin: 2px 0 0;
    font-size: var(--ui-type-14);
    color: var(--ui-neutral-500);
  }
  .portal-user {
    display: flex;
    align-items: center;
    gap: var(--ui-space-3);
    font-size: var(--ui-type-14);
    color: var(--ui-neutral-700);
  }
  .portal-content {
    flex: 1;
    padding: var(--ui-space-6);
    max-width: 900px;
    width: 100%;
    margin: 0 auto;
  }
  .portal-loading {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    min-height: 300px;
    gap: var(--ui-space-4);
    color: var(--ui-neutral-500);
  }
  .spinner {
    width: 32px;
    height: 32px;
    border: 3px solid var(--ui-neutral-200);
    border-top-color: var(--ui-accent);
    border-radius: 50%;
    animation: spin 1s linear infinite;
  }
  @keyframes spin {
    to { transform: rotate(360deg); }
  }
  .data-table {
    width: 100%;
    border-collapse: collapse;
    font-size: var(--ui-type-14);
  }
  .data-table th,
  .data-table td {
    padding: var(--ui-space-3);
    border-bottom: 1px solid var(--ui-neutral-200);
    text-align: left;
  }
  .data-table th {
    font-weight: 600;
    color: var(--ui-neutral-700);
    background: var(--ui-neutral-50);
    white-space: nowrap;
  }
  .data-table tr:last-child td {
    border-bottom: none;
  }
  .meta-line {
    font-size: var(--ui-type-13);
    color: var(--ui-neutral-500);
    margin-top: 2px;
  }
  .notice {
    padding: var(--ui-space-3) var(--ui-space-4);
    border-radius: var(--ui-radius-sm);
    font-size: var(--ui-type-14);
  }
  .notice-warn { background: var(--ui-critical); color: white; }
  .action-row {
    display: flex;
    gap: var(--ui-space-3);
    margin-top: var(--ui-space-4);
  }
  .notice-ok { background: var(--ui-ok, var(--ui-success, #2f7d4f)); color: white; }
  .device-actions {
    display: flex;
    flex-direction: column;
    gap: var(--ui-space-2);
    align-items: flex-start;
  }
  .remove-app-card {
    margin-top: var(--ui-space-4);
    padding: var(--ui-space-4);
    background: var(--ui-neutral-50);
    border-radius: var(--ui-radius-sm);
    border: 1px solid var(--ui-neutral-200);
  }
  .remove-app-card p {
    margin: 0 0 var(--ui-space-3);
    font-size: var(--ui-type-14);
  }
  .remove-app-card select {
    width: 100%;
    padding: var(--ui-space-2) var(--ui-space-3);
    font-size: var(--ui-type-14);
    border: 1px solid var(--ui-neutral-300);
    border-radius: var(--ui-radius-sm);
    background: var(--ui-neutral-0);
    margin-bottom: var(--ui-space-3);
  }
  .web-rules-info {
    margin-top: var(--ui-space-4);
    padding: var(--ui-space-4);
    background: var(--ui-neutral-50);
    border-radius: var(--ui-radius-sm);
  }
  .web-rules-info h4 {
    margin: 0 0 var(--ui-space-3);
    font-size: var(--ui-type-14);
  }
  .web-rules-info ul {
    margin: 0;
    padding-left: var(--ui-space-5);
    color: var(--ui-neutral-600);
  }
  .web-rules-info li {
    margin-bottom: var(--ui-space-2);
  }
  .subscription-card {
    display: flex;
    flex-direction: column;
    gap: var(--ui-space-5);
  }
  .update-uninstall {
    display: flex;
    flex-direction: column;
    gap: var(--ui-space-5);
  }
  .update-uninstall h3 {
    margin: 0 0 var(--ui-space-2);
    font-size: var(--ui-type-16);
    color: var(--ui-neutral-900);
  }
  .update-uninstall ol {
    margin: 0 0 var(--ui-space-4);
    padding-left: var(--ui-space-5);
    color: var(--ui-neutral-700);
  }
  .update-uninstall li {
    margin-bottom: var(--ui-space-2);
  }
  .update-uninstall p {
    margin: 0 0 var(--ui-space-4);
    color: var(--ui-neutral-600);
    font-size: var(--ui-type-14);
  }
  .subscription-status {
    display: flex;
    align-items: center;
    gap: var(--ui-space-3);
  }
  .subscription-details {
    display: flex;
    flex-direction: column;
    gap: var(--ui-space-3);
  }
  .detail-row {
    display: flex;
    align-items: center;
    gap: var(--ui-space-3);
    padding: var(--ui-space-2) 0;
    border-bottom: 1px solid var(--ui-neutral-100);
  }
  .detail-row:last-child {
    border-bottom: none;
  }
  .detail-row strong {
    min-width: 120px;
    color: var(--ui-neutral-700);
  }
  .detail-row code {
    background: var(--ui-neutral-100);
    padding: 2px 6px;
    border-radius: var(--ui-radius-sm);
    font-size: var(--ui-type-13);
  }
  .sign-in-card {
    max-width: 420px;
    margin: var(--ui-space-8) auto;
    padding: var(--ui-space-6);
  }
  .sign-in-form {
    display: flex;
    flex-direction: column;
    gap: var(--ui-space-4);
    margin-top: var(--ui-space-4);
  }
  .form-group {
    display: flex;
    flex-direction: column;
    gap: var(--ui-space-1);
  }
  .sign-in-methods {
    display: flex;
    gap: var(--ui-space-2);
  }
  .method-btn {
    flex: 1;
    padding: var(--ui-space-2) var(--ui-space-3);
    border: 1px solid var(--ui-neutral-200);
    border-radius: var(--ui-radius-sm);
    background: var(--ui-neutral-0);
    color: var(--ui-neutral-700);
    font: inherit;
    font-size: var(--ui-type-13);
    cursor: pointer;
  }
  .method-btn:hover {
    background: var(--ui-neutral-50);
  }
  .method-btn.active {
    border-color: var(--ui-accent);
    background: var(--ui-accent);
    color: white;
  }
  .full-width {
    width: 100%;
  }
  @media (max-width: 640px) {
    .portal-header {
      flex-direction: column;
      gap: var(--ui-space-3);
      text-align: center;
    }
    .portal-content {
      padding: var(--ui-space-4);
    }
    .sign-in-card {
      margin: var(--ui-space-4);
      padding: var(--ui-space-4);
    }
  }
</style>