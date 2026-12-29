<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import {
    createBrowserPasskey,
    createRemoteActionPasskey,
    performPasskeyStepUp,
    ruruApi,
    type ApiAccountSecuritySummary,
    type ApiSessionSummary,
    type AuthMeResponse,
  } from '../lib/api';
  import QrCode from '../lib/QrCode.svelte';
  import { stepUpErrorMessage } from '../lib/stepUpError';
  import { Button, Card, Input, Skeleton, Table } from '../lib/ui';

  interface Props {
    readonly currentAdmin: AuthMeResponse['admin'];
  }

  let { currentAdmin }: Props = $props();

  let loading = $state(true);
  let security = $state<ApiAccountSecuritySummary | null>(null);
  let sessions = $state<ApiSessionSummary[]>([]);
  let errorMsg = $state('');
  let statusMsg = $state('');
  let remoteMsg = $state('');
  let remoteErr = $state('');
  let remoteKeys = $state<string[]>([]);

  // Password form state
  let newPassword = $state('');
  let confirmPassword = $state('');
  let pwBusy = $state(false);

  // TOTP enrollment state
  let totpSecret = $state('');
  let totpUri = $state('');
  let totpCode = $state('');
  let totpBusy = $state(false);

  // Passkey management state
  let passkeyBusy = $state(false);

  // Recovery codes state
  let regenBusy = $state(false);
  let remotePasskeyBusy = $state(false);
  let newRecoveryCodes = $state<string[]>([]);

  async function loadAccount(): Promise<void> {
    loading = true;
    errorMsg = '';
    try {
      const res = await ruruApi.accountSecurity();
      security = res.security;
      sessions = res.sessions ?? [];
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Unable to load account security details.';
    } finally {
      loading = false;
    }
  }

  async function handleSavePassword(e: Event): Promise<void> {
    e.preventDefault();
    errorMsg = '';
    statusMsg = '';
    if (newPassword.length < 12) {
      errorMsg = 'Password must be at least 12 characters.';
      return;
    }
    if (newPassword !== confirmPassword) {
      errorMsg = 'Passwords do not match.';
      return;
    }
    pwBusy = true;
    try {
      const stepup = await performPasskeyStepUp('account.set_password', {
        admin_id: currentAdmin.id,
      });
      await ruruApi.accountSetPassword(newPassword, stepup);
      newPassword = '';
      confirmPassword = '';
      statusMsg = 'Password saved with Argon2id and server side pepper. Your session was rotated cleanly.';
      await loadAccount();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Failed to update password.';
    } finally {
      pwBusy = false;
    }
  }

  async function handleAddPasskey(attachment?: 'platform' | 'cross-platform'): Promise<void> {
    errorMsg = '';
    statusMsg = '';
    passkeyBusy = true;
    try {
      const begin = await ruruApi.accountPasskeyBegin();
      const reg = await createBrowserPasskey(
        begin.challenge,
        begin.email,
        begin.display_name || begin.email,
        attachment
      );
      const res = await ruruApi.accountPasskeyComplete(begin.challenge_id, reg);
      statusMsg = `Added new passkey (${res.passkey.id_prefix}... ${res.passkey.algorithm}). You can now sign in with it on this browser.`;
      await loadAccount();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Passkey registration failed.';
    } finally {
      passkeyBusy = false;
    }
  }

  async function handleRemovePasskey(credId: string): Promise<void> {
    errorMsg = '';
    statusMsg = '';
    passkeyBusy = true;
    try {
      const stepup = await performPasskeyStepUp('account.remove_credential', {
        admin_id: currentAdmin.id,
        kind: 'passkey',
        credential_id: credId,
      });
      await ruruApi.accountRemovePasskey(credId, stepup);
      statusMsg = 'Passkey removed.';
      await loadAccount();
    } catch (err) {
      errorMsg = stepUpErrorMessage(err);
    } finally {
      passkeyBusy = false;
    }
  }

  async function handleBeginTOTP(): Promise<void> {
    errorMsg = '';
    statusMsg = '';
    totpBusy = true;
    try {
      const res = await ruruApi.totpBegin();
      totpSecret = res.secret;
      totpUri = res.otpauth_uri;
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Unable to start authenticator app setup.';
    } finally {
      totpBusy = false;
    }
  }

  async function handleConfirmTOTP(e: Event): Promise<void> {
    e.preventDefault();
    errorMsg = '';
    statusMsg = '';
    totpBusy = true;
    try {
      await ruruApi.totpConfirm(totpCode.trim());
      totpSecret = '';
      totpUri = '';
      totpCode = '';
      statusMsg = 'Authenticator app (TOTP) enabled and session rotated. You can now sign in with Password + TOTP from any browser.';
      await loadAccount();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Invalid 6-digit authenticator code.';
    } finally {
      totpBusy = false;
    }
  }

  async function handleDisableTOTP(): Promise<void> {
    errorMsg = '';
    statusMsg = '';
    totpBusy = true;
    try {
      const stepup = await performPasskeyStepUp('account.remove_credential', {
        admin_id: currentAdmin.id,
        kind: 'totp',
      });
      await ruruApi.accountDisableTOTP(stepup);
      statusMsg = 'Authenticator app (TOTP) removed.';
      await loadAccount();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Could not remove authenticator app.';
    } finally {
      totpBusy = false;
    }
  }

  async function loadRemoteKeys(): Promise<void> {
    try {
      remoteKeys = await ruruApi.listRemoteActionPasskeys();
    } catch {
      remoteKeys = [];
    }
  }

  async function handleRegisterRemoteActionPasskey(): Promise<void> {
    errorMsg = '';
    statusMsg = '';
    remoteMsg = '';
    remoteErr = '';
    remotePasskeyBusy = true;
    try {
      const challenge = crypto.getRandomValues(new Uint8Array(32));
      const challengeB64Url = btoa(String.fromCharCode(...challenge)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
      const created = await createRemoteActionPasskey(challengeB64Url, currentAdmin.email, currentAdmin.display_name ?? currentAdmin.email);
      const stepup = await performPasskeyStepUp('commands.root_register', {
        key_id: created.key_id,
        public_key_spki: created.public_key_spki,
      });
      await ruruApi.registerRootAuthenticator({ key_id: created.key_id, public_key_spki: created.public_key_spki, stepup });
      remoteMsg = 'Remote action passkey registered. Computers enrolled from now on trust it. Computers enrolled earlier need to be enrolled again to trust it.';
      await loadRemoteKeys();
    } catch (err) {
      remoteErr = stepUpErrorMessage(err) || 'Could not register the remote action passkey. Try again.';
    } finally {
      remotePasskeyBusy = false;
    }
  }

  async function handleRegenerateRecoveryCodes(): Promise<void> {
    errorMsg = '';
    statusMsg = '';
    regenBusy = true;
    try {
      const stepup = await performPasskeyStepUp('account.regenerate_recovery', {
        admin_id: currentAdmin.id,
      });
      const res = await ruruApi.accountRegenerateRecoveryCodes(stepup);
      newRecoveryCodes = res.recovery_codes ?? [];
      statusMsg = 'Generated 8 fresh recovery codes. Previous unused codes are now invalid. Save these offline now.';
      await loadAccount();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Failed to regenerate recovery codes.';
    } finally {
      regenBusy = false;
    }
  }

  async function handleRevokeSession(sessionId: string): Promise<void> {
    errorMsg = '';
    try {
      await ruruApi.revokeSession(sessionId);
      statusMsg = 'Session signed out.';
      await loadAccount();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Could not sign out session.';
    }
  }

  async function copyText(text: string, label: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(text);
      statusMsg = `${label} copied to clipboard.`;
    } catch {
      errorMsg = `Copy failed; please copy ${label} manually.`;
    }
  }

  onMount(() => {
    void loadAccount();
    void loadRemoteKeys();
  });
</script>

<div class="glass-content">
  {#if errorMsg}
    <div class="glass-notice glass-notice--warning" role="alert">{errorMsg}</div>
  {/if}
  {#if statusMsg}
    <div class="glass-notice glass-notice--success" role="status">{statusMsg}</div>
  {/if}

  {#if loading && !security}
    <Card heading="Account Summary" subheading="Loading account credentials...">
      <Skeleton lines={6} label="Loading account credentials" />
    </Card>
  {:else if security}
    <Card heading="Account Summary" subheading="Signed in as {security.display_name} ({security.email}) with role {security.role}. Add a password, authenticator app, or extra passkey (including Windows Hello in Edge) so you can sign in from any browser on this PC or another device.">
      <div class="glass-grid-4">
        <div class="glass-surface-dense glass-surface-sm">
          <p style="margin: 0 0 var(--glass-space-1); font-size: var(--glass-type-xs); font-weight: var(--glass-weight-medium); color: var(--glass-text-secondary);">Passkeys</p>
          <p style="margin: 0; font-size: var(--glass-type-lg); font-weight: var(--glass-weight-semibold); color: var(--glass-text-primary);">{security.passkeys.length}</p>
        </div>
        <div class="glass-surface-dense glass-surface-sm">
          <p style="margin: 0 0 var(--glass-space-1); font-size: var(--glass-type-xs); font-weight: var(--glass-weight-medium); color: var(--glass-text-secondary);">Password</p>
          <p style="margin: 0; font-size: var(--glass-type-lg); font-weight: var(--glass-weight-semibold); color: var(--glass-text-primary);">{security.has_password ? 'Set' : 'Not set'}</p>
        </div>
        <div class="glass-surface-dense glass-surface-sm">
          <p style="margin: 0 0 var(--glass-space-1); font-size: var(--glass-type-xs); font-weight: var(--glass-weight-medium); color: var(--glass-text-secondary);">Authenticator (TOTP)</p>
          <p style="margin: 0; font-size: var(--glass-type-lg); font-weight: var(--glass-weight-semibold); color: var(--glass-text-primary);">{security.totp_enabled ? 'Enabled' : 'Off'}</p>
        </div>
        {#if security.is_owner}
          <div class="glass-surface-dense glass-surface-sm">
            <p style="margin: 0 0 var(--glass-space-1); font-size: var(--glass-type-xs); font-weight: var(--glass-weight-medium); color: var(--glass-text-secondary);">Recovery Codes Left</p>
            <p style="margin: 0; font-size: var(--glass-type-lg); font-weight: var(--glass-weight-semibold); color: var(--glass-text-primary);">{security.recovery_codes_remaining} / 8</p>
          </div>
        {/if}
      </div>
    </Card>

    <Card heading="Passkeys (Windows Hello, Phone, Security Key)" subheading="Passkeys are phishing resistant and store only a public key on the Server. Each passkey is bound to the exact hostname it was created on. Existing localhost passkeys keep working on localhost; create an additional passkey when signed in over your LAN hostname. Password plus Authenticator TOTP works from any hostname or LAN address. Your last remaining sign in credential can never be removed.">
      <div class="glass-action-row">
        <Button disabled={passkeyBusy} onclick={() => void handleAddPasskey('platform')}>
          {passkeyBusy ? 'Waiting for device...' : 'Add Windows Hello / This Device Passkey'}
        </Button>
        <Button variant="secondary" disabled={passkeyBusy} onclick={() => void handleAddPasskey()}>
          Add Phone or Security Key Passkey
        </Button>
      </div>

      {#if security.passkeys.length > 0}
        <Table
          columns={[
            { key: 'credential_id', label: 'Credential ID', sortable: false },
            { key: 'algorithm', label: 'Algorithm', sortable: false },
            { key: 'action', label: 'Action', sortable: false },
          ]}
          rows={security.passkeys.map((pk) => ({
            id: pk.credential_id,
            credential_id: `${pk.id_prefix}...`,
            algorithm: pk.algorithm,
            action: 'remove',
          }))}
          caption="Passkeys with credential ID, algorithm, and remove action"
        >
          {#snippet cell(row, col)}
            {#if col === 'action'}
              <Button
                variant="secondary"
                size="sm"
                disabled={passkeyBusy || !security?.can_remove_passkey}
                ariaLabel={security?.can_remove_passkey
                  ? 'Remove this passkey (requires passkey confirmation)'
                  : 'Add another passkey or enable Password + TOTP before removing your last passkey'}
                onclick={() => void handleRemovePasskey(String(row.id))}
              >
                Remove
              </Button>
            {:else}
              {row[col] ?? ''}
            {/if}
          {/snippet}
        </Table>
      {/if}
    </Card>

    <Card heading="Remote action passkey" subheading="Approving a remote action (run a script, uninstall, update) on a computer needs a passkey that the computer already trusts. Register one here with a fresh passkey confirmation. Only the Owner can do this.">
      <p class="glass-text-secondary">After registering, enrol your computers again so they trust this passkey.</p>
      <p class="glass-text-secondary">Registered remote action passkeys: {remoteKeys.length}</p>
      {#if remoteErr}
        <div class="glass-notice glass-notice--warning" role="alert">{remoteErr}</div>
      {/if}
      {#if remoteMsg}
        <div class="glass-notice glass-notice--success" role="status">{remoteMsg}</div>
      {/if}
      <Button onclick={handleRegisterRemoteActionPasskey} disabled={remotePasskeyBusy || !security.is_owner}>
        {remotePasskeyBusy ? 'Registering...' : 'Register remote action passkey'}
      </Button>
    </Card>

    <Card heading="Password (Argon2id + Server Pepper)" subheading="Status: {security.has_password ? 'Password configured' : 'No password set yet'}. Passwords are hashed with Argon2id plus a server side HMAC pepper kept in the master key file outside PostgreSQL, and are always paired with TOTP or a passkey. Changing your password requires fresh passkey verification.">
      <form onsubmit={handleSavePassword} class="glass-form">
        <div class="glass-form-row">
          <Input
            id="acct-new-pw"
            label={security.has_password ? 'New password (12+ characters)' : 'Set password (12+ characters)'}
            type="password"
            autocomplete="new-password"
            minlength={12}
            maxlength={128}
            required
            bind:value={newPassword}
          />
        </div>
        <div class="glass-form-row">
          <Input
            id="acct-confirm-pw"
            label="Confirm password"
            type="password"
            autocomplete="new-password"
            minlength={12}
            maxlength={128}
            required
            bind:value={confirmPassword}
          />
        </div>
        <div class="glass-action-row">
          <Button type="submit" variant="primary" disabled={pwBusy}>
            {pwBusy ? 'Confirm passkey & save...' : security.has_password ? 'Change password' : 'Set password'}
          </Button>
        </div>
      </form>
    </Card>

    <Card heading="Authenticator App (TOTP 2FA)" subheading="Use an authenticator app such as 1Password together with your password to sign in from any browser including Edge or mobile. Secrets are sealed with AES-256-GCM bound to your account.">
      {#if !totpSecret}
        <div class="glass-action-row">
          <Button disabled={totpBusy} onclick={() => void handleBeginTOTP()}>
            {security.totp_enabled ? 'Rotate authenticator app secret' : 'Set up authenticator app'}
          </Button>
          {#if security.totp_enabled}
            <Button
              variant="secondary"
              disabled={totpBusy || !security?.can_disable_totp}
              ariaLabel={security?.can_disable_totp
                ? 'Remove TOTP (requires passkey confirmation)'
                : 'Keep at least 1 passkey before removing TOTP'}
              onclick={() => void handleDisableTOTP()}
            >
              Remove authenticator app
            </Button>
          {/if}
        </div>
      {:else}
        <div class="glass-notice glass-notice--success" role="status">
          <p><strong>Step 1:</strong> Scan this QR code with your authenticator app such as 1Password, or enter the Base32 key manually:</p>
          <QrCode value={totpUri} label="Ruru authenticator setup QR code" />
          <p><strong>Manual Base32 key:</strong> <code>{(totpSecret.match(/.{1,4}/g) ?? []).join(' ')}</code></p>
          <p class="glass-text-secondary">Choose <strong>Time based</strong>. The key only uses letters A to Z and digits 2 to 7, so there is no zero, one, eight or nine in it. Spaces are optional. Using Copy is safest.</p>
          <p><strong>otpauth URI:</strong> <code>{totpUri}</code></p>
          <div class="glass-action-row">
            <Button variant="secondary" onclick={() => void copyText(totpSecret, 'Authenticator secret')}>
              Copy Base32 key
            </Button>
            <Button variant="secondary" onclick={() => void copyText(totpUri, 'otpauth URI')}>
              Copy otpauth URI
            </Button>
          </div>
        </div>
        <form onsubmit={handleConfirmTOTP} class="glass-form">
          <div class="glass-form-row">
            <Input
              id="acct-totp-code"
              label="Step 2: Enter the 6-digit code from your authenticator app"
              type="text"
              inputmode="numeric"
              maxlength={6}
              required
              placeholder="123456"
              bind:value={totpCode}
            />
          </div>
          <div class="glass-action-row">
            <Button type="submit" disabled={totpBusy}>
              {totpBusy ? 'Verifying...' : 'Confirm and enable TOTP'}
            </Button>
            <Button type="button" variant="secondary" onclick={() => {
              totpSecret = '';
              totpUri = '';
              totpCode = '';
            }}>
              Cancel
            </Button>
          </div>
        </form>
      {/if}
    </Card>

    {#if security.is_owner}
      <Card heading="Owner Break-Glass Recovery Codes" subheading="You have {security.recovery_codes_remaining} of 8 single-use 128-bit recovery codes remaining. Use a recovery code on the Sign In page if you ever lose access to your passkeys. Regenerating replaces all existing codes and requires passkey confirmation.">
        <div class="glass-action-row">
          <Button variant="secondary" disabled={regenBusy} onclick={() => void handleRegenerateRecoveryCodes()}>
            {regenBusy ? 'Confirm passkey & regenerate...' : 'Regenerate 8 recovery codes'}
          </Button>
        </div>

        {#if newRecoveryCodes.length > 0}
          <div class="glass-notice glass-notice--warning" role="status">
            <p><strong>Save these 8 codes offline now. They will not be shown again:</strong></p>
            <pre class="glass-code-pre">{newRecoveryCodes.join('\n')}</pre>
            <Button variant="secondary" onclick={() => void copyText(newRecoveryCodes.join('\n'), 'Recovery codes')}>
              Copy all 8 codes
            </Button>
          </div>
        {/if}
      </Card>
    {/if}

    <Card heading="Active Sessions">
      {#if sessions.length === 0}
        <p class="glass-text-secondary">No active sessions reported.</p>
      {:else}
        <Table
          columns={[
            { key: 'session', label: 'Session', sortable: false },
            { key: 'source_ip', label: 'Source IP', sortable: false },
            { key: 'last_seen_at', label: 'Last Seen', sortable: false, nowrap: true },
            { key: 'expires_at', label: 'Expires', sortable: false, nowrap: true },
            { key: 'action', label: 'Action', sortable: false },
          ]}
          rows={sessions.map((s) => ({
            id: s.id,
            session: `${s.id.slice(0, 8)}...`,
            source_ip: s.source_ip || 'local',
            last_seen_at: new Date(s.last_seen_at).toLocaleString(),
            expires_at: new Date(s.expires_at).toLocaleString(),
            action: 'signout',
          }))}
          caption="Active sessions with session ID, source IP, last seen time, expiry, and sign out action"
        >
          {#snippet cell(row, col)}
            {#if col === 'action'}
              <Button variant="secondary" size="sm" onclick={() => void handleRevokeSession(String(row.id))}>
                Sign out
              </Button>
            {:else}
              {row[col] ?? ''}
            {/if}
          {/snippet}
        </Table>
      {/if}
    </Card>
  {/if}
</div>

<style>
  .glass-code-pre {
    background: var(--glass-surface-fill-dense);
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    border-radius: var(--glass-radius-sm);
    padding: var(--glass-space-3);
    overflow-x: auto;
    font-size: var(--glass-type-sm);
    line-height: 1.5;
    white-space: pre-wrap;
    word-break: break-all;
    color: var(--glass-text-primary);
  }

  /* Allow grid items to shrink so long text wraps normally. */
  .glass-grid-4 > .glass-surface-dense {
    min-width: 0;
  }
</style>
