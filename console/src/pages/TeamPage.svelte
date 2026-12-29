<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import {
    performPasskeyStepUp,
    ruruApi,
    type ApiClient,
    type ApiCreateInviteResponse,
    type ApiSessionSummary,
    type ApiTeamAdmin,
    type ApiTeamInvite,
    type AuthMeResponse,
  } from '../lib/api';
  import { Button, Card, HelpDrawer, Skeleton, StatusPill, Table, Badge, PageHeader, Input, Select, Toggle } from '../lib/ui';
  import { teamHelp } from '../lib/help/team';

  // PageHelp for PageHeader (different from HelpContent used by HelpDrawer)
  const teamPageHelp = {
    title: 'Team and access',
    what: 'Invite administrators or client viewers, manage roles, and create 15 minute password reset links when email is not set up.',
    how: 'Every person who signs in to Ruru joins by a single use invite link and must set up a passkey or authenticator app code. When email (SMTP) is configured, Ruru emails the invite link automatically. Otherwise, copy the link and send it securely.',
    tasks: [
      'Invite a new team member: enter email, choose role, select clients, approve with passkey.',
      'Help someone who forgot their password: find them in the Administrators table, select Reset password link, copy and send the 15 minute link.',
    ],
    learnMore: { label: 'Full guide in repository', href: 'docs/design/UX-STANDARD.md' },
  };

  interface Props {
    currentAdmin: AuthMeResponse['admin'];
    clients: ApiClient[];
    smtpConfigured?: boolean;
    onOpenSettings?: () => void;
  }

  let { currentAdmin, clients, smtpConfigured = true, onOpenSettings }: Props = $props();

  let admins = $state<ApiTeamAdmin[]>([]);
  let invites = $state<ApiTeamInvite[]>([]);
  let sessions = $state<ApiSessionSummary[]>([]);
  let loading = $state(false);
  let errMsg = $state('');
  let statusMsg = $state('');

  let totpSecret = $state('');
  let totpURI = $state('');
  let totpConfirmCode = $state('');
  let totpBusy = $state(false);
  let totpMsg = $state('');

  let inviteName = $state('');
  let inviteEmail = $state('');
  let inviteRole = $state('client_admin');
  let selectedTenantIds = $state<string[]>([]);
  let consoleAccess = $state(true);
  let sending = $state(false);
  let createdInvite = $state<ApiCreateInviteResponse | null>(null);
  let copiedLink = $state(false);
  let helpOpen = $state(false);
  let ownerResetLink = $state<{ email: string; url: string; expiresAt: string } | null>(null);
  let copiedReset = $state(false);

  const isMSP = $derived(currentAdmin.role === 'owner' || currentAdmin.role === 'msp_admin');
  const needsTenants = $derived(inviteRole !== 'msp_admin');

  const roleCatalog = [
    {
      id: 'msp_admin',
      label: 'MSP Administrator (all Clients)',
      mspOnly: true,
      desc: 'Full management across every Client organisation and installation settings.',
    },
    {
      id: 'client_admin',
      label: 'Client Administrator (assigned Clients)',
      mspOnly: false,
      desc: 'Manages devices, policies, tokens, and users strictly within assigned Client(s).',
    },
    {
      id: 'analyst',
      label: 'Technician / Security Analyst (analyst)',
      mspOnly: false,
      desc: 'Investigates alerts, triages incidents, and manages responses on assigned Client(s).',
    },
    {
      id: 'escalation_partner',
      label: 'Escalation Partner / External MDR (assigned Clients)',
      mspOnly: true,
      desc: 'Scoped 24/7 MDR or master MSP role: view alerts, triage, and request Stage 3 signed isolation on assigned Clients only. Cannot edit policies, mint tokens, or view SMTP.',
    },
    {
      id: 'viewer',
      label: 'Client Viewer (viewer — read-only)',
      mspOnly: false,
      desc: 'Read-only visibility strictly within assigned Client(s) enforced by PostgreSQL RLS.',
    },
  ];

  const availableRoles = $derived(roleCatalog.filter((r) => !r.mspOnly || isMSP));

  async function loadTeam(): Promise<void> {
    loading = true;
    errMsg = '';
    try {
      const [teamRes, sessRes] = await Promise.all([
        ruruApi.listTeam().catch(() => ({ admins: [], invites: [] })),
        ruruApi.listSessions().catch(() => ({ sessions: [] })),
      ]);
      admins = teamRes.admins ?? [];
      invites = teamRes.invites ?? [];
      sessions = sessRes.sessions ?? [];
    } catch (err) {
      errMsg = err instanceof Error ? err.message : 'Unable to load team members.';
    } finally {
      loading = false;
    }
  }

  async function beginTOTPSetup(): Promise<void> {
    totpBusy = true;
    totpMsg = '';
    errMsg = '';
    try {
      const res = await ruruApi.totpBegin();
      totpSecret = res.secret;
      totpURI = res.otpauth_uri;
    } catch (err) {
      errMsg = err instanceof Error ? err.message : 'Failed to start TOTP setup.';
    } finally {
      totpBusy = false;
    }
  }

  async function confirmTOTPSetup(e: Event): Promise<void> {
    e.preventDefault();
    totpBusy = true;
    totpMsg = '';
    errMsg = '';
    try {
      await ruruApi.totpConfirm(totpConfirmCode.trim());
      totpSecret = '';
      totpURI = '';
      totpConfirmCode = '';
      totpMsg = 'Authenticator app (TOTP) enabled and sealed with AES-256-GCM.';
    } catch (err) {
      errMsg = err instanceof Error ? err.message : 'Invalid 6-digit authenticator code.';
    } finally {
      totpBusy = false;
    }
  }

  async function handleRevokeSession(sessionId: string): Promise<void> {
    errMsg = '';
    try {
      await ruruApi.revokeSession(sessionId);
      statusMsg = 'Session signed out.';
      await loadTeam();
    } catch (err) {
      errMsg = err instanceof Error ? err.message : 'Failed to revoke session.';
    }
  }

  // Suppress unused warning - called via data-action in Table cell HTML
  void handleRevokeSession;

  onMount(() => {
    void loadTeam();
  });

  function toggleTenant(id: string, checked: boolean): void {
    if (checked) {
      if (!selectedTenantIds.includes(id)) {
        selectedTenantIds = [...selectedTenantIds, id];
      }
    } else {
      selectedTenantIds = selectedTenantIds.filter((t) => t !== id);
    }
  }

  async function handleInvite(e: Event): Promise<void> {
    e.preventDefault();
    errMsg = '';
    statusMsg = '';
    createdInvite = null;
    if (needsTenants && selectedTenantIds.length === 0) {
      errMsg = 'Select at least 1 Client organisation for this role.';
      return;
    }
    if (!consoleAccess) {
      errMsg = 'Turn Console access on to send the invitation.';
      return;
    }
    sending = true;
    try {
      const email = inviteEmail.trim().toLowerCase();
      const role = inviteRole.trim();
      const tenant_ids = needsTenants ? [...selectedTenantIds].map((id) => id.trim()).filter(Boolean).sort() : [];
      const invitePayload = { email, role, tenant_ids };
      // Must match Go stepUpTeamInviteV1 after canonicalInviteTarget.
      const stepUpPayload = {
        email: invitePayload.email,
        role: invitePayload.role,
        tenant_ids: invitePayload.tenant_ids,
      };
      const stepup = await performPasskeyStepUp('team.invite', stepUpPayload);
      const res = await ruruApi.createInvite(invitePayload, stepup);
      createdInvite = res;
      inviteName = '';
      inviteEmail = '';
      const display = inviteName || res.invite.email;
      statusMsg = res.email_sent
        ? `Invitation emailed to ${display} over installation SMTP (expires in 48 hours).`
        : `Invitation created for ${display} (expires in 48 hours). Copy the one-time invite link below or configure SMTP in Settings for automatic email delivery.`;
      await loadTeam();
    } catch (err) {
      errMsg = err instanceof Error ? err.message : 'Failed to create invitation.';
    } finally {
      sending = false;
    }
  }

  async function handleRevokeInvite(id: string): Promise<void> {
    errMsg = '';
    try {
      await ruruApi.revokeInvite(id);
      statusMsg = 'Pending invitation revoked.';
      await loadTeam();
    } catch (err) {
      errMsg = err instanceof Error ? err.message : 'Failed to revoke invite.';
    }
  }

  // Suppress unused warning - called via data-action in Table cell HTML
  void handleRevokeInvite;

  async function handleDisableAdmin(adm: ApiTeamAdmin): Promise<void> {
    errMsg = '';
    try {
      // Must match Go stepUpDisableAdminV1.
      const stepup = await performPasskeyStepUp('team.disable', {
        target_admin_id: adm.id.trim(),
      });
      await ruruApi.disableAdmin(adm.id, stepup);
      statusMsg = `Disabled ${adm.email} and revoked all active sessions.`;
      await loadTeam();
    } catch (err) {
      errMsg = err instanceof Error ? err.message : 'Failed to disable administrator.';
    }
  }

  // Suppress unused warning - called via data-action in Table cell HTML
  void handleDisableAdmin;

  async function copyInviteURL(url: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(url);
      copiedLink = true;
      window.setTimeout(() => {
        copiedLink = false;
      }, 2500);
    } catch {
      copiedLink = false;
    }
  }

  async function handleOwnerPasswordReset(adm: ApiTeamAdmin): Promise<void> {
    errMsg = '';
    statusMsg = '';
    ownerResetLink = null;
    try {
      const res = await ruruApi.createOwnerPasswordReset(adm.id);
      ownerResetLink = { email: adm.email, url: res.reset_url, expiresAt: res.expires_at };
      statusMsg = `Created a 15 minute single use password reset link for ${adm.email}.`;
    } catch (err) {
      errMsg = err instanceof Error ? err.message : 'Could not create password reset link.';
    }
  }

  // Suppress unused warning - called via data-action in Table cell HTML
  void handleOwnerPasswordReset;

  async function copyResetURL(url: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(url);
      copiedReset = true;
      window.setTimeout(() => {
        copiedReset = false;
      }, 2500);
    } catch {
      copiedReset = false;
    }
  }

  function clientNameById(id: string): string {
    return clients.find((c) => c.id === id)?.name ?? id.slice(0, 8);
  }

  function getStatusTone(disabled: boolean): 'protected' | 'danger' {
    return disabled ? 'danger' : 'protected';
  }

  function getInviteStatusTone(used: boolean, expired: boolean): 'protected' | 'warning' | 'muted' {
    if (used) return 'protected';
    if (expired) return 'muted';
    return 'warning';
  }

  function getInviteStatusText(used: boolean, expired: boolean): string {
    if (used) return 'Accepted';
    if (expired) return 'Expired';
    return 'Pending';
  }

  function getSessionTone(requireApproval: boolean): 'warning' | 'muted' {
    return requireApproval ? 'warning' : 'muted';
  }

  function getSessionText(requireApproval: boolean): string {
    return requireApproval ? 'Wait for approval' : 'Auto activate';
  }

  // Suppress unused warnings - used in Table cell HTML strings
  void getStatusTone;
  void getSessionTone;
  void getSessionText;
</script>

<PageHeader
  title="Team and access"
  detail="Invite administrators or client viewers and manage roles. Every user joins by a single use invite link and signs in with a passkey or authenticator app code."
  help={teamPageHelp}
>
  {#snippet actions()}
    <Button variant="secondary" onclick={() => { helpOpen = true; }}>
      Help
    </Button>
  {/snippet}
</PageHeader>

<HelpDrawer open={helpOpen} content={teamHelp} onclose={() => { helpOpen = false; }} />

<Card heading="Your account">
  <dl class="glass-kv-list">
    <dt>Signed in administrator</dt>
    <dd>{currentAdmin.display_name} ({currentAdmin.email})</dd>
    <dt>Role</dt>
    <dd><StatusPill tone="protected">{currentAdmin.role}</StatusPill></dd>
  </dl>

  {#if totpMsg}
    <div class="glass-notice glass-notice--success" role="status" style="margin-top: var(--glass-space-4);">{totpMsg}</div>
  {/if}

  <div class="glass-action-row" style="margin-top: var(--glass-space-4);">
    <Button variant="secondary" loading={totpBusy} onclick={() => void beginTOTPSetup()}>
      {totpBusy ? 'Preparing authenticator...' : 'Set up Authenticator App (TOTP)'}
    </Button>
  </div>

  {#if totpSecret}
    <div class="glass-notice glass-notice--info" role="status" style="margin-top: var(--glass-space-4);">
      <strong>Add this key to your authenticator app (Microsoft Authenticator, Google Authenticator, or 1Password):</strong>
      <div style="margin-top: var(--glass-space-2);">Manual Base32 secret: <code>{totpSecret}</code></div>
      <div class="glass-text-muted" style="margin-top: var(--glass-space-1);">URI: <code>{totpURI}</code></div>
      <form class="glass-action-row" style="margin-top: var(--glass-space-4);" onsubmit={confirmTOTPSetup}>
        <Input
          id="totp-code"
          label="Authenticator code"
          type="text"
          inputmode="numeric"
          maxlength={6}
          required
          placeholder="Enter 6-digit code"
          bind:value={totpConfirmCode}
          aria-describedby="totp-code-help"
        />
        <span id="totp-code-help" class="glass-text-muted">Enter the 6-digit code from your authenticator app</span>
        <Button type="submit" loading={totpBusy}>Verify &amp; enable TOTP</Button>
      </form>
    </div>
  {/if}

  {#if sessions.length > 0}
    <h3 style="margin-top: var(--glass-space-5); margin-bottom: var(--glass-space-3); font-size: var(--glass-type-lg); font-weight: var(--glass-weight-semibold);">Your active sessions ({sessions.length})</h3>
    <Table
      columns={[
        { key: 'source_ip', label: 'Source IP', sortable: true },
        { key: 'last_seen_at', label: 'Last active', sortable: true, nowrap: true },
        { key: 'expires_at', label: 'Expires', sortable: true, nowrap: true },
        { key: 'action', label: 'Action', sortable: false },
      ]}
      rows={sessions.map((s) => ({
        id: s.id,
        source_ip: s.source_ip || 'local',
        last_seen_at: s.last_seen_at,
        expires_at: s.expires_at,
        action: 'revoke',
      }))}
        caption="Your active sessions with source IP, last active time, expiry, and revoke action"
>
        {#snippet cell(row, col)}
          {#if col === 'action'}
            <button type="button" class="glass-button glass-button--secondary glass-button--sm" onclick={() => void handleRevokeSession(String(row.id))}>
              Sign out
            </button>
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
  {/if}
</Card>

{#if !smtpConfigured}
  <div class="glass-notice glass-notice--warning" role="status" style="margin-top: var(--glass-space-4);">
    <span>Email (SMTP) is not set up yet. New invites and password resets will give you a link to copy and share until email is configured.</span>
    {#if onOpenSettings}
      <Button variant="secondary" size="sm" onclick={onOpenSettings} style="margin-left: var(--glass-space-3);">Set up email</Button>
    {/if}
  </div>
{/if}

{#if ownerResetLink}
  <div class="glass-notice glass-notice--success" role="status" style="margin-top: var(--glass-space-4);">
    <strong>Password reset link for {ownerResetLink.email}</strong> (expires in 15 minutes, single use):
    <code style="display:block;word-break:break-all;margin:var(--glass-space-2) 0;">{ownerResetLink.url}</code>
    <Button variant="secondary" size="sm" onclick={() => void copyResetURL(ownerResetLink!.url)}>
      {copiedReset ? 'Copied reset link' : 'Copy reset link'}
    </Button>
  </div>
{/if}

{#if isMSP || currentAdmin.role === 'client_admin'}
  <Card heading="Invite team member, Client user, or Escalation Partner">
    {#if errMsg}
      <div class="glass-notice glass-notice--warning" role="alert" style="margin-bottom: var(--glass-space-3);">{errMsg}</div>
    {/if}
    {#if statusMsg}
      <div class="glass-notice glass-notice--success" role="status" style="margin-bottom: var(--glass-space-3);">{statusMsg}</div>
    {/if}

    <form onsubmit={handleInvite}>
      <div class="glass-form-grid">
        <Input
          id="inv-name"
          label="Full name"
          required
          placeholder="Alex Rivera"
          bind:value={inviteName}
          tip="The name shown to other administrators. The invited user confirms it when they accept the invite and set their password."
        />
        <Input
          id="inv-email"
          label="Email address"
          type="email"
          required
          placeholder="tech@clientcompany.co.nz"
          bind:value={inviteEmail}
          tip="The invite is sent to this address. If SMTP is not set up, copy the invite link after it is created."
        />
        <Select
          id="inv-role"
          label="Role"
          options={availableRoles.map((r) => ({ value: r.id, label: r.label }))}
          bind:value={inviteRole}
          help="Choose the least access this person needs. Client roles are isolated by PostgreSQL Row Level Security so they can only see assigned clients."
        />
        <Toggle
          id="inv-console-access"
          label="Console access"
          bind:checked={consoleAccess}
          help="When on, the invited user can sign in to the Ruru console. When off, no invitation is sent."
        />
      </div>

      <div class="glass-text-secondary" style="margin-top: var(--glass-space-4);">{roleCatalog.find((r) => r.id === inviteRole)?.desc ?? ''}</div>

      {#if !consoleAccess}
        <div class="glass-notice glass-notice--info" role="status" style="margin-top: var(--glass-space-4);">
          Console access is off, so no invitation will be sent. Turn Console access on to invite this user.
        </div>
      {/if}

      {#if needsTenants}
        <fieldset class="glass-fieldset" style="margin-top: var(--glass-space-4);">
          <legend>Assigned Client organisation(s)</legend>
          <div class="glass-checkbox-list">
            {#each clients as c (c.id)}
              <label class="glass-checkbox-row">
                <input
                  type="checkbox"
                  checked={selectedTenantIds.includes(c.id)}
                  onchange={(e) => toggleTenant(c.id, (e.currentTarget as HTMLInputElement).checked)}
                />
                <strong>{c.name}</strong>
                {#if c.is_self}
                  <Badge tone="protected">Self</Badge>
                {/if}
              </label>
            {/each}
          </div>
        </fieldset>
      {/if}

      <div class="glass-action-row">
        <Button type="submit" loading={sending} disabled={sending || !consoleAccess}>
          {sending ? 'Sending invitation...' : consoleAccess ? 'Create 48-hour invitation' : 'Turn Console access on to invite'}
        </Button>
      </div>
    </form>

    {#if createdInvite}
      <div class="glass-notice glass-notice--success" role="status" style="margin-top: var(--glass-space-4);">
        <strong>One-time invitation link for {createdInvite.invite.email}</strong>
        {#if createdInvite.email_error}
          <div class="glass-text-muted" style="margin-top: var(--glass-space-1);">SMTP warning: {createdInvite.email_error}</div>
        {/if}
        <pre class="glass-code-pre" style="margin-top: var(--glass-space-4);">{createdInvite.invite_url}</pre>
        <div class="glass-action-row" style="margin-top: var(--glass-space-3);">
          <Button variant="secondary" onclick={() => void copyInviteURL(createdInvite!.invite_url)}>
            {copiedLink ? 'Copied invite link' : 'Copy invite link'}
          </Button>
        </div>
      </div>
    {/if}
  </Card>

  <Card heading="Active accounts ({admins.length})">
    <div class="glass-card-header-actions">
      <Button variant="secondary" loading={loading} onclick={() => void loadTeam()}>
        {loading ? 'Refreshing...' : 'Refresh'}
      </Button>
    </div>

    {#if loading && admins.length === 0}
      <Skeleton lines={5} label="Loading team members" />
    {:else if admins.length === 0}
      <div class="glass-text-secondary">No accounts loaded yet.</div>
    {:else}
      <Table
        columns={[
          { key: 'user', label: 'User', sortable: true },
          { key: 'role', label: 'Role', sortable: true },
          { key: 'scope', label: 'Client scope', sortable: false },
          { key: 'status', label: 'Status', sortable: true, nowrap: true },
          { key: 'actions', label: 'Actions', sortable: false },
        ]}
        rows={admins.map((adm) => ({
          id: adm.id,
          user: adm.display_name,
          email: adm.email,
          role: adm.role,
          scope: adm.role === 'owner' || adm.role === 'msp_admin' ? 'All Clients (MSP scope)' : (adm.tenant_ids ?? []).map(clientNameById).join(', ') || 'None',
          status: adm.disabled ? 'Disabled' : 'Active',
          disabled: adm.disabled,
          isCurrent: adm.id === currentAdmin.id,
        }))}
        caption="Active accounts with user name, role, client scope, status, and actions"
>
        {#snippet cell(row, col)}
          {#if col === 'user'}
            <strong>{row.user}</strong>
            <div class="glass-text-muted">{row.email}</div>
          {:else if col === 'role'}
            <StatusPill tone="protected">{row.role}</StatusPill>
          {:else if col === 'status'}
            <StatusPill tone={row.statusTone === 'protected' ? 'protected' : row.statusTone === 'warning' ? 'warning' : row.statusTone === 'danger' ? 'danger' : 'info'}>{row.status}</StatusPill>
          {:else if col === 'actions'}
            {#if currentAdmin.role === 'owner' && !row.disabled && !row.isCurrent}
              <Button variant="secondary" size="sm" onclick={() => void handleOwnerPasswordReset(row as unknown as ApiTeamAdmin)}>
                Reset password link
              </Button>
            {:else if isMSP && !row.disabled && row.role !== 'owner' && !row.isCurrent}
              <Button variant="secondary" size="sm" onclick={() => void handleDisableAdmin(row as unknown as ApiTeamAdmin)} style="margin-left: var(--glass-space-2);">
                Disable
              </Button>
            {:else}
              <span class="glass-text-muted">-</span>
            {/if}
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
    {/if}
  </Card>

  <Card heading="Pending and recent invitations ({invites.length})">
    {#if loading && invites.length === 0}
      <Skeleton lines={5} label="Loading invitations" />
    {:else if invites.length === 0}
      <div class="glass-text-secondary">No invitations sent yet.</div>
    {:else}
      <Table
        columns={[
          { key: 'email', label: 'Email', sortable: true },
          { key: 'role', label: 'Role', sortable: true },
          { key: 'clients', label: 'Clients', sortable: false },
          { key: 'status', label: 'Status', sortable: true, nowrap: true },
          { key: 'expires', label: 'Expires', sortable: true, nowrap: true },
          { key: 'actions', label: 'Actions', sortable: false },
        ]}
        rows={invites.map((inv) => {
          const used = Boolean(inv.used_at);
          const expired = new Date(inv.expires_at).getTime() <= Date.now();
          return {
            id: inv.id,
            email: inv.email,
            role: inv.role,
            clients: inv.role === 'msp_admin' ? 'All Clients' : (inv.tenant_ids ?? []).map(clientNameById).join(', ') || 'None',
            status: getInviteStatusText(used, expired),
            statusTone: getInviteStatusTone(used, expired),
            expires: inv.expires_at,
            used,
            expired,
            isMSP,
          };
        })}
        caption="Pending and recent invitations with email, role, assigned clients, status, expiry, and actions"
>
        {#snippet cell(row, col)}
          {#if col === 'email'}
            <strong>{row.email}</strong>
          {:else if col === 'status'}
            <StatusPill tone={row.statusTone === 'protected' ? 'protected' : row.statusTone === 'warning' ? 'warning' : row.statusTone === 'danger' ? 'danger' : 'info'}>{row.status}</StatusPill>
          {:else if col === 'actions'}
            {#if row.isMSP && !row.used}
              <Button variant="secondary" size="sm" onclick={() => void handleRevokeInvite(String(row.id))}>
                Revoke
              </Button>
            {:else}
              <span class="glass-text-muted">-</span>
            {/if}
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
    {/if}
  </Card>
{/if}

<style>
  .glass-kv-list {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: var(--glass-space-3) var(--glass-space-5);
    margin-top: var(--glass-space-3);
  }
  .glass-kv-list dt {
    color: var(--glass-text-secondary);
    font-weight: var(--glass-weight-medium);
  }
  .glass-kv-list dd {
    margin: 0;
    color: var(--glass-text-primary);
    word-break: break-word;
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
  .glass-notice--info {
    background: var(--glass-status-info-bg);
    border: 1px solid var(--glass-status-info-border);
    color: var(--glass-status-info);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-info-glow);
  }

  .glass-text-secondary { color: var(--glass-text-secondary); }
  .glass-text-muted { color: var(--glass-text-muted); font-size: var(--glass-type-sm); }

  .glass-action-row {
    display: flex;
    gap: var(--glass-space-3);
    align-items: center;
    flex-wrap: wrap;
  }

  .glass-form-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
    gap: var(--glass-space-4);
    margin-bottom: var(--glass-space-4);
  }

  .glass-fieldset {
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    border-radius: var(--glass-radius-md);
    padding: var(--glass-space-4);
    background: var(--glass-surface-fill);
    backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    -webkit-backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
  }
  .glass-fieldset legend {
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-primary);
    margin-bottom: var(--glass-space-3);
  }

  .glass-checkbox-list {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-2);
  }
  .glass-checkbox-row {
    display: flex;
    align-items: center;
    gap: var(--glass-space-3);
    cursor: pointer;
    font-size: var(--glass-type-base);
  }
  .glass-checkbox-row input[type="checkbox"] {
    width: 18px;
    height: 18px;
    accent-color: var(--glass-aurora-teal);
  }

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

  .glass-card-header-actions {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: var(--glass-space-4);
    margin-bottom: var(--glass-space-4);
  }
</style>