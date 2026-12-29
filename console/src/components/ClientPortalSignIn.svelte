<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import RuruLogo from '../lib/RuruLogo.svelte';
  import { Button, Card, Input } from '../lib/ui';

  interface Props {
    clientName: string;
    clientId: string;
    shortName: string;
    providers: Array<{
      id: string;
      name: string;
      preset?: string;
      issuer: string;
      client_app_id: string;
      authorization_endpoint?: string;
    }>;
    consoleRpId?: string;
    consoleCaSha256?: string;
    lanLocalURL?: string;
    trustCommand: string;
    trustCmdCopied: boolean;
    loginEmail: string;
    loginPassword: string;
    loginTOTPCode: string;
    loginRecoveryCode: string;
    loginError: string;
    passkeyTrustHint: boolean;
    isRawIPHost: boolean;
    loginBusy: boolean;
    onCopyTrustCommand: () => void;
    onPasskeySignIn: (e: Event) => void;
    onPasswordTOTPSignIn: (e: Event) => void;
    onOwnerRecoverySignIn: (e: Event) => void;
    onClearError: () => void;
  }

  let {
    clientName = '',
    clientId = '',
    shortName = '',
    providers = [],
    consoleRpId = '',
    consoleCaSha256 = '',
    lanLocalURL = '',
    trustCommand,
    trustCmdCopied,
    loginEmail = $bindable(''),
    loginPassword = $bindable(''),
    loginTOTPCode = $bindable(''),
    loginRecoveryCode = $bindable(''),
    loginError = $bindable(''),
    passkeyTrustHint = $bindable(false),
    isRawIPHost,
    loginBusy,
    onCopyTrustCommand,
    onPasskeySignIn,
    onPasswordTOTPSignIn,
    onOwnerRecoverySignIn,
    onClearError,
  }: Props = $props();

  let step = $state<1 | 2>(1);
  let secondFactor = $state<'passkey' | 'totp' | 'recovery'>('passkey');

  function handleStep1Continue(e: Event): void {
    e.preventDefault();
    if (!loginEmail.trim()) {
      return;
    }
    onClearError();
    secondFactor = 'passkey';
    step = 2;
  }

  function handleStep1Passkey(): void {
    onClearError();
    secondFactor = 'passkey';
    step = 2;
  }

  function backToStep1(): void {
    onClearError();
    step = 1;
    secondFactor = 'passkey';
  }

  function base64urlEncode(input: string): string {
    return btoa(input).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
  }

  async function handleOIDCSignIn(providerId: string): Promise<void> {
    onClearError();
    const provider = providers.find((p) => p.id === providerId);
    if (!provider) {
      loginError = 'SSO provider not configured for your Company.';
      return;
    }
    // Build the authorization URL with state bound to provider and Client
    const state = base64urlEncode(JSON.stringify({ provider_id: providerId, client_id: clientId, nonce: crypto.randomUUID() }));
    const params = new URLSearchParams({
      response_type: 'code',
      client_id: provider.client_app_id || '',
      redirect_uri: `${window.location.origin}/c/${encodeURIComponent(shortName)}/oidc/callback`,
      scope: 'openid email profile',
      state,
      nonce: crypto.randomUUID(),
    });
    // Use the provider's authorization_endpoint if available (from OIDC discovery),
    // otherwise fall back to issuer + Keycloak path for Microsoft preset
    const authEndpoint = provider.authorization_endpoint || (provider.preset
      ? `https://login.microsoftonline.com/${provider.preset}/oauth2/v2.0/authorize`
      : `${provider.issuer}/protocol/openid-connect/auth`);
    const authUrl = `${authEndpoint}?${params.toString()}`;
    window.location.href = authUrl;
  }
</script>

<main class="signin-shell">
  <div class="signin-wrap">
    <Card>
      <div class="signin-brand">
        <RuruLogo size={40} />
        <div>
          <h1 class="signin-title">Sign in to {clientName}</h1>
          <p class="signin-subtitle">Client portal</p>
        </div>
      </div>

      {#if loginError}
        <div class="notice notice-warn signin-alert" role="alert">{loginError}</div>
      {/if}

      {#if step === 1}
        <p class="signin-copy">
          Enter your email to continue.
        </p>
        <form class="signin-form" onsubmit={handleStep1Continue}>
          <Input
            id="signin-email"
            label="Email address"
            type="email"
            autocomplete="username"
            bind:value={loginEmail}
          />
          <div class="signin-actions">
            <Button type="submit" variant="primary">
              Continue
            </Button>
          </div>
        </form>

        {#if providers.length > 0}
          <div class="signin-divider">
            <span>or sign in with</span>
          </div>
          <div class="signin-sso-buttons">
            {#each providers as provider (provider.id)}
              <Button
                variant="secondary"
                onclick={() => handleOIDCSignIn(provider.id)}
              >
                {provider.name}
              </Button>
            {/each}
          </div>
        {/if}

        <div class="signin-passkey-alt">
          <Button variant="secondary" onclick={handleStep1Passkey}>
            Sign in with a passkey
          </Button>
        </div>
      {:else}
        <div class="signin-account-bar">
          <span>Signing in as <strong>{loginEmail}</strong></span>
          <Button variant="quiet" onclick={backToStep1}>Change</Button>
        </div>

        {#if secondFactor === 'passkey'}
          {#if passkeyTrustHint || isRawIPHost}
            <div class="notice notice-warn signin-alert" role="alert">
              <strong>Browser certificate trust required for passkeys:</strong>
              Browsers block passkeys on untrusted certificates or raw IP addresses.
              {#if lanLocalURL}
                Sign in at <code>{lanLocalURL}</code> after trusting the Console CA
              {/if}
              or use your authenticator app code below.
              {#if consoleCaSha256}
                <div class="signin-meta">
                  Console CA SHA-256: <code>{consoleCaSha256}</code>
                </div>
              {/if}
              <div class="signin-actions">
                <code class="signin-code">{trustCommand}</code>
                <Button variant="secondary" onclick={onCopyTrustCommand}>
                  {trustCmdCopied ? 'Copied trust command' : 'Copy trust command'}
                </Button>
              </div>
            </div>
          {/if}

          <form class="signin-form" onsubmit={onPasskeySignIn}>
            <p class="signin-copy">
              Confirm with Windows Hello, a security key, or a passkey on this device
              {#if consoleRpId}
                (bound to <code>{consoleRpId}</code>).
              {:else}
                .
              {/if}
            </p>
            <div class="signin-actions">
              <Button type="submit" variant="primary" loading={loginBusy}>
                Use your passkey
              </Button>
            </div>
          </form>

          <div class="signin-fallbacks">
            <Button
              variant="quiet"
              onclick={() => {
                onClearError();
                secondFactor = 'totp';
              }}
            >
              Use a code from your authenticator app
            </Button>
            <Button
              variant="quiet"
              onclick={() => {
                onClearError();
                secondFactor = 'recovery';
              }}
            >
              Use a recovery code
            </Button>
          </div>
        {:else if secondFactor === 'totp'}
          <form class="signin-form" onsubmit={onPasswordTOTPSignIn}>
            <p class="signin-copy">
              Enter the 6-digit code from your authenticator app.
            </p>
            {#if !loginPassword}
              <Input
                id="totp-password"
                label="Password"
                type="password"
                autocomplete="current-password"
                required
                bind:value={loginPassword}
              />
            {/if}
            <Input
              id="totp-code"
              label="Authenticator code"
              autocomplete="one-time-code"
              required
              help="6 digits from Microsoft Authenticator, Google Authenticator, or 1Password."
              bind:value={loginTOTPCode}
            />
            <div class="signin-actions">
              <Button type="submit" variant="primary" loading={loginBusy}>
                Sign in
              </Button>
              <Button
                variant="quiet"
                onclick={() => {
                  onClearError();
                  secondFactor = 'passkey';
                }}
              >
                Use your passkey instead
              </Button>
            </div>
          </form>
        {:else}
          <form class="signin-form" onsubmit={onOwnerRecoverySignIn}>
            <p class="signin-copy">
              Enter 1 single-use recovery code from initial setup to register a new passkey in this
              browser.
            </p>
            <Input
              id="recovery-code"
              label="Recovery code"
              required
              help="Format: XXXXX-XXXXX-XXXXX-XXXXX-XXXXXX"
              bind:value={loginRecoveryCode}
            />
            <div class="signin-actions">
              <Button type="submit" variant="primary" loading={loginBusy}>
                Recover account and register passkey
              </Button>
              <Button
                variant="quiet"
                onclick={() => {
                  onClearError();
                  secondFactor = 'passkey';
                }}
              >
                Back to passkey
              </Button>
            </div>
          </form>
        {/if}
      {/if}
    </Card>
  </div>
</main>

<style>
  .signin-shell {
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: var(--ui-space-6);
    background: var(--ui-neutral-50);
  }
  .signin-wrap {
    width: min(440px, 100%);
  }
  .signin-brand {
    display: flex;
    align-items: center;
    gap: var(--ui-space-3);
    margin-bottom: var(--ui-space-4);
  }
  .signin-title {
    margin: 0;
    font-size: var(--ui-type-20);
    line-height: 1.25;
  }
  .signin-subtitle {
    margin: 2px 0 0;
    font-size: var(--ui-type-14);
    color: var(--ui-neutral-500);
  }
  .signin-copy {
    margin: 0 0 var(--ui-space-4);
    color: var(--ui-neutral-500);
    font-size: var(--ui-type-14);
    line-height: 1.5;
  }
  .signin-alert {
    margin-bottom: var(--ui-space-4);
  }
  .signin-form {
    display: flex;
    flex-direction: column;
    gap: var(--ui-space-4);
  }
  .signin-actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--ui-space-3);
    margin-top: var(--ui-space-2);
  }
  .signin-passkey-alt {
    margin-top: var(--ui-space-4);
    padding-top: var(--ui-space-4);
    border-top: 1px solid var(--ui-neutral-200);
  }
  .signin-account-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--ui-space-2);
    padding: var(--ui-space-2) var(--ui-space-3);
    margin-bottom: var(--ui-space-4);
    border-radius: var(--ui-radius-sm);
    background: var(--ui-neutral-100);
    font-size: var(--ui-type-14);
  }
  .signin-fallbacks {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--ui-space-1);
    margin-top: var(--ui-space-4);
    padding-top: var(--ui-space-3);
    border-top: 1px solid var(--ui-neutral-200);
  }
  .signin-divider {
    display: flex;
    align-items: center;
    gap: var(--ui-space-3);
    margin: var(--ui-space-4) 0;
    color: var(--ui-neutral-500);
    font-size: var(--ui-type-14);
  }
  .signin-divider::before,
  .signin-divider::after {
    content: '';
    flex: 1;
    height: 1px;
    background: var(--ui-neutral-200);
  }
  .signin-sso-buttons {
    display: flex;
    flex-direction: column;
    gap: var(--ui-space-2);
  }
  .signin-meta {
    margin-top: var(--ui-space-2);
    font-size: var(--ui-type-12);
    word-break: break-all;
  }
  .signin-code {
    display: block;
    font-size: var(--ui-type-12);
    word-break: break-all;
  }
</style>