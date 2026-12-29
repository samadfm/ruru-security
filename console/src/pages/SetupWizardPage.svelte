<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { createBrowserPasskey, ruruApi } from '../lib/api';
  import RuruLogo from '../lib/RuruLogo.svelte';
  import { Button, Card, Input, Select, Toggle, HelpDrawer } from '../lib/ui';
  import { setupHelp } from '../lib/help/setup';

  interface Props {
    serverAddresses: string[];
    detectedAgentAddresses?: string[];
    installMode?: 'single_company' | 'provider';
    onFinish: () => Promise<void>;
  }

  let { serverAddresses, detectedAgentAddresses = [], installMode = 'single_company', onFinish }: Props = $props();
  const isSingleCompany = $derived(installMode === 'single_company');

  function isLoopbackAddress(raw: string): boolean {
    const low = raw.trim().toLowerCase();
    return low.includes('localhost') || low.includes('127.0.0.1') || low.includes('[::1]');
  }

  let bootstrapCode = $state('');
  let installationName = $state('Ruru');
  let serverUrl = $state('https://localhost:8443');
  let urlInit = $state(false);
  $effect(() => {
    if (!urlInit) {
      const preferred =
        detectedAgentAddresses.find((u) => !isLoopbackAddress(u)) ??
        serverAddresses.find((u) => !isLoopbackAddress(u)) ??
        detectedAgentAddresses[0] ??
        serverAddresses[0];
      if (preferred) {
        serverUrl = preferred;
        urlInit = true;
      }
    }
  });
  let consoleBindMode = $state<'localhost' | 'lan'>('localhost');
  let consoleLanIP = $state('192.168.1.10');

  let ownerEmail = $state('');
  let ownerName = $state('');
  let ownerPassword = $state('');

  let firstClientName = $state('My Office (This PC and Laptops)');
  let firstClientIsSelf = $state(true);
  let country = $state('New Zealand');

  let busy = $state(false);
  let errorMsg = $state('');
  let recoveryCodes = $state<string[]>([]);
  let helpOpen = $state(false);
  let passwordErr = $derived(
    ownerPassword.length > 0 && ownerPassword.length < 12
      ? 'Backup password must be at least 12 characters.'
      : ''
  );

  const serverUrlIsLoopback = $derived(isLoopbackAddress(serverUrl));

  async function handleCompleteSetup(e: Event): Promise<void> {
    e.preventDefault();
    errorMsg = '';
    busy = true;
    try {
      const code = bootstrapCode.trim();
      const begin = await ruruApi.setupBeginRegister(ownerEmail.trim(), code);
      const reg = await createBrowserPasskey(begin.challenge, ownerEmail.trim(), ownerName.trim());
      const res = await ruruApi.setupComplete(
        {
          installation_name: installationName.trim(),
          server_addresses: [serverUrl.trim()],
          owner_email: ownerEmail.trim(),
          owner_name: ownerName.trim(),
          owner_password: ownerPassword || undefined,
          challenge_id: begin.challenge_id,
          registration: reg,
          first_client_name: isSingleCompany ? installationName.trim() : firstClientName.trim(),
          first_client_is_self: isSingleCompany ? true : firstClientIsSelf,
          country: country.trim(),
          contact_email: ownerEmail.trim(),
        },
        code
      );
      recoveryCodes = res.recovery_codes ?? [];
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Setup failed.';
    } finally {
      busy = false;
    }
  }
</script>

<Card>
  <div class="wizard-header">
    <div class="brand-row">
      <RuruLogo size={42} />
      <div>
        <h1 class="wizard-title">First start setup</h1>
        <p class="wizard-muted">
          Create the owner account for this new Ruru installation. New team members join by invite
          link afterwards because a self hosted security console never allows open public sign up.
        </p>
      </div>
    </div>
    <Button variant="secondary" onclick={() => {
      helpOpen = true;
    }}>
      Help
    </Button>
  </div>

  <HelpDrawer
    open={helpOpen}
    content={setupHelp}
    onclose={() => {
      helpOpen = false;
    }}
  />

  {#if errorMsg}
    <div class="glass-notice glass-notice--warning wizard-notice" role="alert">{errorMsg}</div>
  {/if}

  {#if recoveryCodes.length > 0}
    <div class="glass-notice glass-notice--success wizard-notice">
      <strong>Setup complete.</strong> Save these 8 single use Owner recovery codes offline now.
      They are shown only once.
    </div>
    <pre class="wizard-recovery-codes">{recoveryCodes.join('\n')}</pre>
    <div class="wizard-action-row">
      <Button variant="primary" onclick={onFinish}>
        I have saved my recovery codes, continue to Sign in
      </Button>
    </div>
  {:else}
    <form class="wizard-form" onsubmit={handleCompleteSetup}>
      <Input
        id="wiz-code"
        label="Bootstrap setup code"
        type="text"
        required
        placeholder="XXXXX-XXXXX-XXXXX-XXXXX-XXXXXX"
        bind:value={bootstrapCode}
        tip="Printed once by the Ruru Server installer or service log. It locks setup so only someone on the server computer can create the owner account."
      />
      <Input
        id="wiz-install"
        label={isSingleCompany ? 'Company name' : 'Installation name'}
        type="text"
        required
        bind:value={installationName}
      />
      <Input
        id="wiz-url"
        label="Primary Agent Gateway HTTPS URL"
        type="url"
        required
        bind:value={serverUrl}
      />
      <Select
        id="wiz-console-bind"
        label="Admin console network access (port 9443)"
        options={[
          { value: 'localhost', label: 'This computer only (127.0.0.1:9443, recommended)' },
          { value: 'lan', label: 'Local office network (LAN IP on port 9443)' },
        ]}
        bind:value={consoleBindMode}
      />
      {#if consoleBindMode === 'lan'}
        <Input
          id="wiz-lan-ip"
          label="Console LAN IP address"
          type="text"
          bind:value={consoleLanIP}
        />
      {/if}
      <Input
        id="wiz-email"
        label="Owner email"
        type="email"
        required
        bind:value={ownerEmail}
      />
      <Input
        id="wiz-name"
        label="Owner display name"
        type="text"
        required
        bind:value={ownerName}
      />
      <Input
        id="wiz-pass"
        label="Optional backup password"
        type="password"
        bind:value={ownerPassword}
        error={passwordErr}
        tip="At least 12 characters. Lets you sign in with password plus an authenticator app code if you are on another browser. Your passkey is still registered."
      />
      {#if !isSingleCompany}
        <Input
          id="wiz-client"
          label="First Client (organisation) name"
          type="text"
          required
          bind:value={firstClientName}
        />
      {/if}
      <Input
        id="wiz-country"
        label="Country"
        type="text"
        bind:value={country}
      />

      {#if serverUrlIsLoopback}
        <div class="glass-notice glass-notice--warning wizard-notice" role="status">
          <strong>Loopback address warning:</strong> Using <code>localhost</code> or
          <code>127.0.0.1</code> as your primary agent gateway only allows enrolling this Server PC.
          Enter this PC's LAN IP or hostname (for example <code>https://192.168.1.10:8444</code>) so
          office laptops can enrol cleanly.
        </div>
      {/if}

      {#if !isSingleCompany}
        <div class="glass-notice wizard-notice">
          <strong>What is a Self Client?</strong> Ruru groups devices by Client organisation. Keeping
          the box below ticked creates your own organisation first so you can protect this Server PC
          and your own office laptops immediately. You can add separate customer Clients later from
          the Clients page.
        </div>

        <div class="wizard-action-row">
          <Toggle
            id="wiz-self-client"
            label="Mark this first Client as my own organisation (Self Client)"
            bind:checked={firstClientIsSelf}
          />
        </div>
      {/if}

      {#if consoleBindMode === 'lan'}
        <div class="glass-notice glass-notice--warning wizard-notice" role="alert">
          <strong>LAN access warning:</strong> Binding the admin console to {consoleLanIP}:9443
          makes sign in reachable on your office network. Keep Windows Firewall restricted to
          LocalSubnet and never forward port 9443 on your router (only forward the agent gateway
          port).
        </div>
      {/if}

      <div class="wizard-action-row">
        <Button type="submit" variant="primary" loading={busy} disabled={busy}>
          {busy ? 'Registering passkey and initializing...' : 'Register Owner passkey and finish setup'}
        </Button>
      </div>
    </form>
  {/if}
</Card>

<style>
  .wizard-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--glass-space-4);
    margin-bottom: var(--glass-space-5);
    flex-wrap: wrap;
  }
  .brand-row {
    display: flex;
    align-items: center;
    gap: var(--glass-space-3);
    flex: 1;
    flex-wrap: wrap;
  }
  .wizard-title {
    margin: 0;
    font-size: var(--glass-type-xl);
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-primary);
  }
  .wizard-muted {
    margin: var(--glass-space-1) 0 0;
    font-size: var(--glass-type-base);
    color: var(--glass-text-secondary);
  }
  .wizard-notice {
    margin-top: var(--glass-space-4);
  }
  .wizard-recovery-codes {
    margin: var(--glass-space-3) 0 var(--glass-space-4);
    padding: var(--glass-space-3);
    border-radius: var(--glass-radius-sm);
    background: var(--glass-surface-fill-dense);
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    overflow-x: auto;
    font-size: var(--glass-type-sm);
    line-height: 1.5;
    white-space: pre-wrap;
    word-break: break-all;
    color: var(--glass-text-primary);
  }
  .wizard-form {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-4);
  }
  .wizard-action-row {
    display: flex;
    gap: var(--glass-space-3);
    align-items: center;
    flex-wrap: wrap;
    margin-top: var(--glass-space-4);
  }
</style>
