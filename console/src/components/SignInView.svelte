<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import RuruLogo from '../lib/RuruLogo.svelte';
  import { Button, Card, Input } from '../lib/ui';

  interface Props {
    installationName?: string;
    consoleRpId?: string;
    consoleCaSha256?: string;
    smtpConfigured?: boolean;
    lanLocalURL?: string;
    trustCommand: string;
    trustCmdCopied: boolean;
    inviteMode: boolean;
    inviteToken: string;
    inviteDisplayName: string;
    invitePassword: string;
    inviteNotice: string;
    inviteBusy: boolean;
    resetMode?: boolean;
    resetToken?: string;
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
    onAcceptInvite: (e: Event) => void;
    onRequestPasswordReset: (email: string) => Promise<string>;
    onCompletePasswordReset: (token: string, newPassword: string) => Promise<void>;
    onClearError: () => void;
  }

  let {
    installationName = '',
    consoleRpId = '',
    consoleCaSha256 = '',
    smtpConfigured = false,
    lanLocalURL = '',
    trustCommand,
    trustCmdCopied,
    inviteMode = $bindable(false),
    inviteToken = $bindable(''),
    inviteDisplayName = $bindable(''),
    invitePassword = $bindable(''),
    inviteNotice,
    inviteBusy,
    resetMode = $bindable(false),
    resetToken = $bindable(''),
    loginEmail = $bindable(''),
    loginPassword = $bindable(''),
    loginTOTPCode = $bindable(''),
    loginRecoveryCode = $bindable(''),
    loginError,
    passkeyTrustHint,
    isRawIPHost,
    loginBusy,
    onCopyTrustCommand,
    onPasskeySignIn,
    onPasswordTOTPSignIn,
    onOwnerRecoverySignIn,
    onAcceptInvite,
    onRequestPasswordReset,
    onCompletePasswordReset,
    onClearError,
  }: Props = $props();

  let step = $state<1 | 2>(1);
  let secondFactor = $state<'passkey' | 'totp' | 'recovery'>('passkey');
  let forgotMode = $state(false);
  let forgotBusy = $state(false);
  let forgotStatus = $state('');
  let newResetPassword = $state('');
  let resetBusy = $state(false);
  let resetInlineErr = $derived(
    newResetPassword.length > 0 && newResetPassword.length < 12
      ? 'Password must be at least 12 characters.'
      : ''
  );

  async function handleForgotSubmit(e: Event): Promise<void> {
    e.preventDefault();
    if (!loginEmail.trim()) return;
    onClearError();
    forgotStatus = '';
    forgotBusy = true;
    try {
      forgotStatus = await onRequestPasswordReset(loginEmail.trim());
    } finally {
      forgotBusy = false;
    }
  }

  async function handleResetCompleteSubmit(e: Event): Promise<void> {
    e.preventDefault();
    if (newResetPassword.length < 12) return;
    onClearError();
    resetBusy = true;
    try {
      await onCompletePasswordReset(resetToken, newResetPassword);
      newResetPassword = '';
      resetToken = '';
      resetMode = false;
      forgotMode = false;
      step = 1;
    } finally {
      resetBusy = false;
    }
  }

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
</script>

<div class="glass-aurora" aria-hidden="true">
  <div class="blob-1"></div>
  <div class="blob-2"></div>
  <div class="blob-3"></div>
  <div class="blob-4"></div>
</div>

<main class="signin-shell">
  <div class="signin-wrap">
    <Card class="glass-card--lg" heading="" subheading="">
      <div class="signin-brand">
        <RuruLogo size={40} />
        <div>
          <h1 class="signin-title">
            {#if inviteMode}
              Accept your Ruru invitation
            {:else if resetMode}
              Choose a new password
            {:else if forgotMode}
              Reset your password
            {:else if step === 1}
              Sign in to Ruru
            {:else}
              Verify it is you
            {/if}
          </h1>
          {#if !inviteMode && installationName && installationName !== 'Ruru'}
            <p class="signin-subtitle">{installationName}</p>
          {/if}
        </div>
      </div>

      {#if inviteNotice}
        <div class="glass-card glass-card--dense glass-status--protected" role="status">{inviteNotice}</div>
      {/if}
      {#if loginError}
        <div class="glass-card glass-card--dense glass-status--warning" role="alert">{loginError}</div>
      {/if}

      {#if inviteMode}
        <p class="signin-copy">
          Activate your invited account by registering a passkey and an optional backup password
          (12 or more characters).
        </p>
        <form class="signin-form" onsubmit={onAcceptInvite}>
          <Input id="acc-token" label="Invitation token" required bind:value={inviteToken} />
          <Input id="acc-name" label="Your display name" required bind:value={inviteDisplayName} />
          <Input
            id="acc-pass"
            label="Optional backup password"
            type="password"
            help="At least 12 characters if you want password + authenticator sign in as a fallback."
            bind:value={invitePassword}
          />
          <div class="signin-actions">
            <Button type="submit" variant="primary" loading={inviteBusy}>
              Register passkey and activate account
            </Button>
            <Button
              variant="ghost"
              onclick={() => {
                inviteMode = false;
                onClearError();
              }}
            >
              Back to sign in
            </Button>
          </div>
        </form>
      {:else if resetMode}
        <p class="signin-copy">
          Enter a new password of at least 12 characters. Your passkey or authenticator app code
          will still be required when you sign in.
        </p>
        <form class="signin-form" onsubmit={handleResetCompleteSubmit}>
          <Input
            id="reset-new-password"
            label="New password"
            type="password"
            autocomplete="new-password"
            help={resetInlineErr || 'At least 12 characters.'}
            bind:value={newResetPassword}
          />
          <div class="signin-actions">
            <Button
              type="submit"
              variant="primary"
              loading={resetBusy}
              disabled={newResetPassword.length < 12}
            >
              Save new password
            </Button>
            <Button
              variant="ghost"
              onclick={() => {
                resetMode = false;
                onClearError();
              }}
            >
              Back to sign in
            </Button>
          </div>
        </form>
      {:else if forgotMode}
        {#if smtpConfigured}
          <p class="signin-copy">
            Enter your email address and we will send a single use reset link that expires in 15
            minutes.
          </p>
          {#if forgotStatus}
            <div class="glass-card glass-card--dense glass-status--protected" role="status">{forgotStatus}</div>
          {/if}
          <form class="signin-form" onsubmit={handleForgotSubmit}>
            <Input
              id="forgot-email"
              label="Email address"
              type="email"
              autocomplete="username"
              bind:value={loginEmail}
            />
            <div class="signin-actions">
              <Button type="submit" variant="primary" loading={forgotBusy}>
                Send reset link
              </Button>
              <Button
                variant="ghost"
                onclick={() => {
                  forgotMode = false;
                  forgotStatus = '';
                  onClearError();
                }}
              >
                Back to sign in
              </Button>
            </div>
          </form>
        {:else}
          <p class="signin-copy">
            Ask your Ruru owner to reset your password. The owner can create a 15 minute reset link
            from the Team page.
          </p>
          <p class="signin-copy">
            If you are the Ruru owner and are locked out, use 1 of your saved recovery codes or run
            the recovery command on the server computer.
          </p>
          <div class="signin-actions">
            <Button
              variant="secondary"
              onclick={() => {
                forgotMode = false;
                step = 2;
                secondFactor = 'recovery';
                onClearError();
              }}
            >
              Use a recovery code
            </Button>
            <Button
              variant="ghost"
              onclick={() => {
                forgotMode = false;
                onClearError();
              }}
            >
              Back to sign in
            </Button>
          </div>
        {/if}
      {:else if step === 1}
        <p class="signin-copy">
          Enter your administrator email and password to continue.
        </p>
        <form class="signin-form" onsubmit={handleStep1Continue}>
          <Input
            id="signin-email"
            label="Email address"
            type="email"
            autocomplete="username"
            bind:value={loginEmail}
          />
          <Input
            id="signin-password"
            label="Password"
            type="password"
            autocomplete="current-password"
            bind:value={loginPassword}
          />
          <div class="signin-actions">
            <Button type="submit" variant="primary">
              Continue
            </Button>
            <Button
              variant="ghost"
              onclick={() => {
                forgotMode = true;
                forgotStatus = '';
                onClearError();
              }}
            >
              Forgot password
            </Button>
            <Button
              variant="ghost"
              onclick={() => {
                inviteMode = true;
                onClearError();
              }}
            >
              Have an invite link?
            </Button>
          </div>
        </form>
        <div class="signin-passkey-alt">
          <Button variant="secondary" onclick={handleStep1Passkey}>
            Sign in with a passkey
          </Button>
        </div>
      {:else}
        <div class="signin-account-bar">
          <span>Signing in as <strong>{loginEmail}</strong></span>
          <Button variant="ghost" onclick={backToStep1}>Change</Button>
        </div>

        {#if secondFactor === 'passkey'}
          {#if passkeyTrustHint || isRawIPHost}
            <div class="glass-card glass-card--dense glass-status--warning" role="alert">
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
              variant="ghost"
              onclick={() => {
                onClearError();
                secondFactor = 'totp';
              }}
            >
              Use a code from your authenticator app
            </Button>
            <Button
              variant="ghost"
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
                variant="ghost"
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
                variant="ghost"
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
    padding: var(--glass-space-6);
    background: var(--glass-bg-deep);
  }
  .signin-wrap {
    width: min(440px, 100%);
  }
  .signin-brand {
    display: flex;
    align-items: center;
    gap: var(--glass-space-3);
    margin-bottom: var(--glass-space-4);
  }
  .signin-title {
    margin: 0;
    font-size: var(--glass-type-xl);
    line-height: 1.25;
    color: var(--glass-text-primary);
  }
  .signin-subtitle {
    margin: 2px 0 0;
    font-size: var(--glass-type-base);
    color: var(--glass-text-secondary);
  }
  .signin-copy {
    margin: 0 0 var(--glass-space-4);
    color: var(--glass-text-secondary);
    font-size: var(--glass-type-base);
    line-height: 1.5;
  }
  .signin-form {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-4);
  }
  .signin-actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--glass-space-3);
    margin-top: var(--glass-space-2);
  }
  .signin-passkey-alt {
    margin-top: var(--glass-space-4);
    padding-top: var(--glass-space-4);
    border-top: 1px solid var(--glass-border-subtle);
  }
  .signin-account-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--glass-space-2);
    padding: var(--glass-space-2) var(--glass-space-3);
    margin-bottom: var(--glass-space-4);
    border-radius: var(--glass-radius-sm);
    background: var(--glass-surface-fill);
    backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    -webkit-backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    font-size: var(--glass-type-base);
  }
  .signin-fallbacks {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--glass-space-1);
    margin-top: var(--glass-space-4);
    padding-top: var(--glass-space-3);
    border-top: 1px solid var(--glass-border-subtle);
  }
  .signin-meta {
    margin-top: var(--glass-space-2);
    font-size: var(--glass-type-sm);
    word-break: break-all;
  }
  .signin-code {
    display: block;
    font-size: var(--glass-type-sm);
    word-break: break-all;
    color: var(--glass-text-secondary);
    font-family: var(--glass-font);
  }
  .glass-card--lg {
    padding: var(--glass-space-8);
  }
</style>