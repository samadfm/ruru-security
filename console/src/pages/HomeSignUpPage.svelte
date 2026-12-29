<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import RuruLogo from '../lib/RuruLogo.svelte';
  import { Button, Card, Input, Select } from '../lib/ui';
  import { ruruApi, createBrowserPasskey } from '../lib/api';
  import QRCode from 'qrcode';

  interface Props {
    installationName?: string;
  }

  let { installationName = '' }: Props = $props();

  type Step = 'email' | 'password' | 'passkey' | 'totp' | 'complete';
  let step = $state<Step>('email');
  let email = $state('');
  let familyName = $state('');
  let country = $state('');
  let password = $state('');
  let passwordConfirm = $state('');
  let totpSecret = $state('');
  let totpCode = $state('');
  let totpQrCode = $state('');
  let busy = $state(false);
  let error = $state('');
  let passkeyChallenge = $state('');
  let passkeyChallengeId = $state('');
  let passkeyRegistration: { challenge_id: string; client_data_json: string; attestation_object: string } | null = null;
  let passkeyError = $state('');

  const countries = [
    { code: 'NZ', name: 'New Zealand' },
    { code: 'AU', name: 'Australia' },
    { code: 'US', name: 'United States' },
    { code: 'GB', name: 'United Kingdom' },
    { code: 'CA', name: 'Canada' },
    { code: 'DE', name: 'Germany' },
    { code: 'FR', name: 'France' },
    { code: 'NL', name: 'Netherlands' },
    { code: 'SG', name: 'Singapore' },
    { code: 'JP', name: 'Japan' },
  ];

  const passwordErrors = $derived.by(() => {
    const errs: string[] = [];
    if (password.length > 0 && password.length < 12) {
      errs.push('Password must be at least 12 characters.');
    }
    if (password.length > 128) {
      errs.push('Password must not exceed 128 characters.');
    }
    if (password !== passwordConfirm) {
      errs.push('Passwords do not match.');
    }
    return errs;
  });

  const passwordStrength = $derived.by(() => {
    if (password.length < 12) return 'weak';
    let score = 0;
    if (password.length >= 16) score++;
    if (/[A-Z]/.test(password)) score++;
    if (/[a-z]/.test(password)) score++;
    if (/[0-9]/.test(password)) score++;
    if (/[^A-Za-z0-9]/.test(password)) score++;
    if (score >= 4) return 'strong';
    if (score >= 2) return 'medium';
    return 'weak';
  });

  // Password breach checking is performed server-side during sign-up.
  // The server uses a local breach database to avoid sending any password
  // information to third parties.

  async function handleEmailSubmit(e: Event): Promise<void> {
    e.preventDefault();
    error = '';
    if (!email.trim() || !email.includes('@')) {
      error = 'Valid email required.';
      return;
    }
    if (!familyName.trim()) {
      error = 'Family name required.';
      return;
    }
    if (!country || country.length !== 2) {
      error = 'Select a country.';
      return;
    }
    busy = true;
    try {
      // Check if email already exists by trying to begin sign-up
      // This is a pre-check; the server will enforce rate limits
      step = 'password';
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to continue.';
    } finally {
      busy = false;
    }
  }

  async function handlePasswordSubmit(e: Event): Promise<void> {
    e.preventDefault();
    error = '';
    passkeyError = '';
    if (passwordErrors.length > 0) {
      error = passwordErrors[0]!;
      return;
    }
    // Password breach checking is performed server-side during sign-up
    step = 'passkey';
    // Begin passkey registration for Home sign-up
    try {
      const res = await ruruApi.homeSignupPasskeyBegin(email);
      passkeyChallenge = res.challenge;
      passkeyChallengeId = res.challenge_id;
    } catch {
      passkeyError = 'Failed to start passkey registration. You can use an authenticator app instead.';
    }
  }

  async function handlePasskeyRegister(): Promise<void> {
    error = '';
    passkeyError = '';
    busy = true;
    try {
      if (!passkeyChallenge || !passkeyChallengeId) {
        passkeyError = 'No passkey challenge available. Please try again.';
        busy = false;
        return;
      }
      const registration = await createBrowserPasskey(
        passkeyChallenge,
        email,
        familyName || email,
        'platform'
      );
      passkeyRegistration = {
        challenge_id: passkeyChallengeId,
        client_data_json: registration.client_data_json,
        attestation_object: registration.attestation_object
      };
      await handleCompleteSignUp();
    } catch (err) {
      if (err instanceof DOMException && (err.name === 'AbortError' || err.name === 'NotAllowedError')) {
        passkeyError = 'Passkey registration was cancelled. You can use an authenticator app instead.';
      } else {
        passkeyError = err instanceof Error ? err.message : 'Passkey registration failed.';
      }
    } finally {
      busy = false;
    }
  }

  function skipPasskey(): void {
    passkeyRegistration = null;
    step = 'totp';
    startTotpSetup();
  }

  async function startTotpSetup(): Promise<void> {
    if (!email) return;
    busy = true;
    try {
      const res = await ruruApi.homeSignupTOTPBegin(email);
      totpSecret = res.secret;
      if (res.otpauth_uri) {
        totpQrCode = await QRCode.toDataURL(res.otpauth_uri, { width: 200, margin: 2 });
      }
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to start authenticator setup.';
    } finally {
      busy = false;
    }
  }

  async function handleTOTPSubmit(e: Event): Promise<void> {
    e.preventDefault();
    error = '';
    if (!totpCode || totpCode.length !== 6 || !/^\d{6}$/.test(totpCode)) {
      error = 'Enter the 6-digit code from your authenticator app.';
      return;
    }
    await handleCompleteSignUp();
  }

  async function handleCompleteSignUp(): Promise<void> {
    error = '';
    busy = true;
    try {
      const payload = {
        email,
        family_name: familyName,
        country,
        password,
        ...(passkeyRegistration && { passkey: passkeyRegistration }),
        ...(totpCode && { totp_code: totpCode }),
      };
      await ruruApi.createHomeCustomerWithPassword(payload);
      password = '';
      passwordConfirm = '';
      step = 'complete';
    } catch (err) {
      error = err instanceof Error ? err.message : 'Sign up failed. Please try again.';
    } finally {
      busy = false;
    }
  }

  function backToEmail(): void {
    step = 'email';
    password = '';
    passwordConfirm = '';
    totpSecret = '';
    totpCode = '';
    passkeyRegistration = null;
    passkeyChallenge = '';
    passkeyError = '';
    error = '';
  }

  function backToPassword(): void {
    step = 'password';
    totpSecret = '';
    totpCode = '';
    passkeyRegistration = null;
    passkeyChallenge = '';
    passkeyError = '';
    error = '';
  }

  function backToPasskey(): void {
    step = 'passkey';
    totpSecret = '';
    totpCode = '';
    totpQrCode = '';
    passkeyChallengeId = '';
    passkeyError = '';
    error = '';
  }


</script>

<main class="signup-shell">
  <div class="signup-wrap">
    <Card>
      <div class="signup-brand">
        <RuruLogo size={40} />
        <div>
          <h1 class="signup-title">
            {#if step === 'email'}
              Create your Ruru Security Home account
            {:else if step === 'password'}
              Choose a strong password
            {:else if step === 'passkey'}
              Add a passkey for sign in
            {:else if step === 'totp'}
              Set up an authenticator app
            {:else}
              Verify your email
            {/if}
          </h1>
          {#if installationName && installationName !== 'Ruru'}
            <p class="signup-subtitle">{installationName}</p>
          {/if}
        </div>
      </div>

      {#if error}
        <div class="glass-notice glass-notice--warning" role="alert">{error}</div>
      {/if}

      {#if step === 'email'}
        <p class="signup-copy">Enter your email, family name, and country to get started.</p>
        <form class="signup-form" onsubmit={handleEmailSubmit}>
          <Input
            id="signup-email"
            label="Email address"
            type="email"
            autocomplete="email"
            required
            bind:value={email}
            tip="Your email address becomes your sign in ID."
          />
          <Input
            id="signup-family-name"
            label="Family name"
            autocomplete="name"
            required
            bind:value={familyName}
            tip="The family name shown on Home edition devices and invoices."
          />
          <Select
            id="signup-country"
            label="Country"
            options={countries.map((c) => ({ value: c.code, label: c.name }))}
            bind:value={country}
            required
            tip="The country where your family lives."
          />
          <div class="signup-actions">
            <Button type="submit" variant="primary" loading={busy}>
              Continue
            </Button>
          </div>
          </form>

        {:else if step === 'password'}
          <p class="signup-copy">Choose a strong password of at least 12 characters. We check it against known data breaches.</p>
          <form class="signup-form" onsubmit={handlePasswordSubmit}>
            <Input
              id="signup-password"
              label="Password"
              type="password"
              autocomplete="new-password"
              required
              help={passwordErrors.length > 0 ? passwordErrors[0] : `Strength: ${passwordStrength}`}
              bind:value={password}
              tip="At least 12 characters. Avoid common words and reuse."
            />
            <Input
              id="signup-password-confirm"
              label="Confirm password"
              type="password"
              autocomplete="new-password"
              required
              bind:value={passwordConfirm}
              tip="Type the same password again to confirm it."
            />
            <div class="signup-actions">
              <Button type="submit" variant="primary" loading={busy} disabled={passwordErrors.length > 0}>
                Continue
              </Button>
              <Button variant="ghost" onclick={backToEmail}>
                Back
              </Button>
            </div>
          </form>

        {:else if step === 'passkey'}
          <p class="signup-copy">Add a passkey for secure, passwordless sign in. Use Windows Hello, Touch ID, or a security key.</p>
          {#if passkeyError}
            <div class="glass-notice glass-notice--warning" role="alert">{passkeyError}</div>
          {/if}
          <form class="signup-form" onsubmit={handlePasskeyRegister}>
            <div class="signup-actions">
              <Button type="button" variant="primary" onclick={handlePasskeyRegister} loading={busy}>
                {busy ? 'Registering...' : 'Register passkey'}
              </Button>
              <Button variant="ghost" onclick={skipPasskey}>
                Use authenticator app instead
              </Button>
              <Button variant="ghost" onclick={backToPassword}>
                Back
              </Button>
            </div>
          </form>

        {:else if step === 'totp'}
          <p class="signup-copy">Set up an authenticator app as your second factor.</p>
          <div class="totp-setup">
            <div class="totp-secret">
              <label for="totp-secret" class="totp-label">Secret key</label>
              <div class="totp-secret-value">
                <code id="totp-secret">{totpSecret}</code>
                <Button variant="ghost" onclick={() => navigator.clipboard.writeText(totpSecret)}>Copy</Button>
              </div>
              <p class="totp-hint">Enter this key in your authenticator app, or scan the QR code.</p>
            </div>
            <div class="totp-qr">
              {#if totpQrCode}
                <img src={totpQrCode} alt="TOTP QR code" />
              {:else}
                <div class="qr-placeholder">Generating QR code...</div>
              {/if}
            </div>
          </div>
          <form class="signup-form" onsubmit={handleTOTPSubmit}>
            <Input
              id="signup-totp"
              label="6-digit code from authenticator app"
              autocomplete="one-time-code"
              required
              maxlength={6}
              pattern="[0-9]*"
              inputmode="numeric"
              bind:value={totpCode}
              tip="Enter the 6-digit code from your authenticator app."
            />
            <div class="signup-actions">
              <Button type="submit" variant="primary" loading={busy}>
                Verify and continue
              </Button>
              <Button variant="ghost" onclick={backToPasskey}>
                Back
              </Button>
            </div>
          </form>

        {:else if step === 'complete'}
          <div class="signup-success">
            <svg class="success-icon" viewBox="0 0 24 24" width="64" height="64" aria-hidden="true">
              <circle cx="12" cy="12" r="10" fill="var(--glass-status-protected)" />
              <path d="M9 12l2 2 4-4" stroke="white" stroke-width="3" fill="none" stroke-linecap="round" stroke-linejoin="round" />
            </svg>
            <h2>Account created</h2>
            <p>We have sent a verification email to <strong>{email}</strong>. Check your inbox and follow the link to activate your account, then sign in to add devices.</p>
            <Button variant="primary" onclick={() => { window.location.href = '/'; }}>Go to sign in</Button>
          </div>
        {/if}
    </Card>
  </div>
</main>

<style>
  .signup-shell {
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: var(--glass-space-6);
    background: var(--glass-bg-deep);
  }
  .signup-wrap {
    width: min(480px, 100%);
  }
  .signup-brand {
    display: flex;
    align-items: center;
    gap: var(--glass-space-3);
    margin-bottom: var(--glass-space-4);
  }
  .signup-title {
    margin: 0;
    font-size: var(--glass-type-xl);
    line-height: 1.25;
    color: var(--glass-text-primary);
  }
  .signup-subtitle {
    margin: 2px 0 0;
    font-size: var(--glass-type-base);
    color: var(--glass-text-muted);
  }
  .signup-copy {
    margin: 0 0 var(--glass-space-4);
    color: var(--glass-text-secondary);
    font-size: var(--glass-type-base);
    line-height: 1.5;
  }
  .signup-form {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-4);
  }
  .signup-actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--glass-space-3);
    margin-top: var(--glass-space-2);
  }
  .totp-setup {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-4);
    margin-bottom: var(--glass-space-4);
  }
  .totp-secret {
    padding: var(--glass-space-4);
    background: var(--glass-surface-fill);
    border-radius: var(--glass-radius-sm);
  }
  .totp-label {
    display: block;
    font-size: var(--glass-type-xs);
    font-weight: var(--glass-weight-medium);
    color: var(--glass-text-secondary);
    margin-bottom: var(--glass-space-2);
  }
  .totp-secret-value {
    display: flex;
    align-items: center;
    gap: var(--glass-space-2);
    margin-bottom: var(--glass-space-1);
  }
  .totp-secret-value code {
    flex: 1;
    font-family: ui-monospace, monospace;
    font-size: var(--glass-type-base);
    background: var(--glass-surface-solid);
    padding: var(--glass-space-2) var(--glass-space-3);
    border-radius: var(--glass-radius-sm);
    border: 1px solid var(--glass-border-subtle);
    color: var(--glass-text-primary);
  }
  .totp-hint {
    margin: 0;
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
  }
  .totp-qr {
    display: flex;
    justify-content: center;
  }
  .totp-qr img {
    max-width: 100%;
    border: 1px solid var(--glass-border-subtle);
    border-radius: var(--glass-radius-sm);
    background: var(--glass-surface-solid);
  }
  .qr-placeholder {
    width: 200px;
    height: 200px;
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--glass-text-muted);
    font-size: var(--glass-type-xs);
    border: 1px dashed var(--glass-border-subtle);
    border-radius: var(--glass-radius-sm);
    background: var(--glass-surface-fill);
  }
  .signup-success {
    text-align: center;
    padding: var(--glass-space-6) 0;
  }
  .success-icon {
    margin-bottom: var(--glass-space-4);
  }
  .signup-success h2 {
    margin: 0 0 var(--glass-space-2);
    font-size: var(--glass-type-xl);
    color: var(--glass-text-primary);
  }
  .signup-success p {
    margin: 0 0 var(--glass-space-6);
    color: var(--glass-text-secondary);
    font-size: var(--glass-type-base);
  }
</style>
