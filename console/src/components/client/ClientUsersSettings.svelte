<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { performPasskeyStepUp, ruruApi, type ApiTeamAdmin, type ApiTeamInvite, type AuthMeResponse } from '../../lib/api';
  import { Button, Card, EmptyState, InfoTip, Input, Modal, PageHeader, Select, Skeleton, StatusPill, Table, Toggle } from '../../lib/ui';

  interface Props {
    clientId: string;
    clientName: string;
    currentAdmin: AuthMeResponse['admin'] | null;
  }

  let { clientId, clientName, currentAdmin }: Props = $props();

  const roleCatalog = [
    { id: 'client_admin', label: 'Client admin', desc: 'Manages devices, policies, and users for your Company.' },
    { id: 'viewer', label: 'Viewer', desc: 'Can view devices, policies, and reports for your Company.' },
  ];

  let admins = $state<ApiTeamAdmin[]>([]);
  let invites = $state<ApiTeamInvite[]>([]);
  let loading = $state(true);
  let errMsg = $state('');
  let statusMsg = $state('');

  let showAddUser = $state(false);
  let newEmail = $state('');
  let newDisplayName = $state('');
  let newRole = $state('client_admin');
  let newConsoleAccess = $state(true);
  let newPassword = $state('');
  let addSaving = $state(false);
  let addErr = $state('');

  let editingUser = $state<ApiTeamAdmin | null>(null);
  let editRole = $state('viewer');
  let editSaving = $state(false);
  let editErr = $state('');

  let disablingId = $state('');

  const currentRole = $derived(currentAdmin?.tenant_roles?.[clientId] ?? currentAdmin?.role ?? '');
  const canManage = $derived(
    currentRole === 'owner' || currentRole === 'msp_admin' || currentRole === 'client_admin'
  );

  const rows = $derived(
    admins.map((adm) => {
      const isCurrent = currentAdmin?.id === adm.id;
      const active = !adm.disabled;
      return {
        id: adm.id,
        name: adm.display_name || adm.email,
        email: adm.email,
        role: roleLabel(roleFor(adm)),
        access: active ? 'On' : 'Off',
        disabled: adm.disabled,
        isCurrent,
        canChangeRole: canManage && active && !isCurrent,
        canDisable: canManage && active && !isCurrent,
      };
    })
  );

  const pendingInvites = $derived(
    invites.filter((inv) => !inv.used_at && new Date(inv.expires_at).getTime() > Date.now())
  );

  function roleFor(admin: ApiTeamAdmin): string {
    return admin.tenant_roles?.[clientId] ?? admin.role;
  }

  function roleLabel(role: string): string {
    return roleCatalog.find((item) => item.id === role)?.label ?? role;
  }

  function roleDescription(role: string): string {
    return roleCatalog.find((item) => item.id === role)?.desc ?? '';
  }

  async function loadUsers(): Promise<void> {
    loading = true;
    errMsg = '';
    try {
      const res = await ruruApi.listClientUsers(clientId);
      admins = [...(res.users ?? [])].sort((a, b) => a.email.localeCompare(b.email));
      invites = [...(res.invites ?? [])].sort((a, b) => a.email.localeCompare(b.email));
    } catch (err) {
      errMsg = err instanceof Error ? err.message : 'Unable to load users for your Company.';
    } finally {
      loading = false;
    }
  }

  function openAddUser(): void {
    newEmail = '';
    newDisplayName = '';
    newRole = 'client_admin';
    newConsoleAccess = true;
    newPassword = '';
    addErr = '';
    showAddUser = true;
  }

  function closeAddUser(): void {
    if (addSaving) return;
    showAddUser = false;
  }

  async function handleAddUser(e: SubmitEvent): Promise<void> {
    e.preventDefault();
    addErr = '';
    statusMsg = '';
    const email = newEmail.trim().toLowerCase();
    const displayName = newDisplayName.trim();
    const role = newRole.trim();
    if (!email || !displayName) {
      addErr = 'Enter a name and email address.';
      return;
    }
    if (newConsoleAccess && !newPassword) {
      addErr = 'Enter a password to turn console access on.';
      return;
    }
    addSaving = true;
    try {
      // Must match Go canonicalInviteTarget: the server binds console_access into the step-up hash.
      const stepup = await performPasskeyStepUp('team.invite', {
        email,
        role,
        tenant_ids: [clientId.trim()].sort(),
        console_access: newConsoleAccess,
      });
      const payload: {
        email: string;
        display_name: string;
        role: string;
        console_access: boolean;
        password?: string;
      } = {
        email,
        display_name: displayName,
        role,
        console_access: newConsoleAccess,
      };
      if (newConsoleAccess) payload.password = newPassword;
      await ruruApi.createClientUser(clientId, payload, stepup);
      const message = newConsoleAccess
        ? `Added ${displayName}. They can now sign in to ${clientName}.`
        : `Added ${displayName} with console access off.`;
      showAddUser = false;
      statusMsg = message;
      await loadUsers();
    } catch (err) {
      addErr = err instanceof Error ? err.message : 'Unable to add this user.';
    } finally {
      addSaving = false;
    }
  }

  function openRoleDialog(user: ApiTeamAdmin): void {
    editingUser = user;
    editRole = roleFor(user) === 'client_admin' ? 'client_admin' : 'viewer';
    editErr = '';
  }

  function openRoleDialogById(id: string): void {
    const user = admins.find((item) => item.id === id);
    if (user) openRoleDialog(user);
  }

  function closeRoleDialog(): void {
    if (editSaving) return;
    editingUser = null;
  }

  async function handleChangeRole(e: SubmitEvent): Promise<void> {
    e.preventDefault();
    if (!editingUser) return;
    editErr = '';
    statusMsg = '';
    const role = editRole.trim();
    if (role === roleFor(editingUser)) {
      editingUser = null;
      return;
    }
    editSaving = true;
    try {
      const stepup = await performPasskeyStepUp('team.role_change', {
        target_admin_id: editingUser.id.trim(),
        role,
        tenant_ids: [clientId.trim()].sort(),
      });
      await ruruApi.updateClientUserRole(clientId, editingUser.id, role, stepup);
      const email = editingUser.email;
      editingUser = null;
      statusMsg = `Changed ${email} to ${roleLabel(role)}.`;
      await loadUsers();
    } catch (err) {
      editErr = err instanceof Error ? err.message : 'Unable to change this role.';
    } finally {
      editSaving = false;
    }
  }

  async function handleDisable(user: ApiTeamAdmin): Promise<void> {
    errMsg = '';
    statusMsg = '';
    disablingId = user.id;
    try {
      const stepup = await performPasskeyStepUp('team.disable', {
        target_admin_id: user.id.trim(),
      });
      await ruruApi.disableClientUser(clientId, user.id, stepup);
      statusMsg = `Turned off console access for ${user.email}.`;
      await loadUsers();
    } catch (err) {
      errMsg = err instanceof Error ? err.message : 'Unable to turn off console access.';
    } finally {
      disablingId = '';
    }
  }

  function disableById(id: string): void {
    const user = admins.find((item) => item.id === id);
    if (user) void handleDisable(user);
  }

  $effect(() => {
    void loadUsers();
  });
</script>

<PageHeader title="Users and sign in" detail={`Add people who can sign in to ${clientName}. They only see your Company and can be turned off at any time.`}>
  {#snippet actions()}
    <div class="glass-action-row">
      <Button variant="secondary" loading={loading} onclick={() => void loadUsers()}>Refresh</Button>
      {#if canManage}
        <Button onclick={openAddUser}>Add user</Button>
      {/if}
    </div>
  {/snippet}
</PageHeader>

{#if errMsg}
  <div class="glass-notice glass-notice--warning" role="alert" style="margin-top: var(--glass-space-4);">{errMsg}</div>
{/if}
{#if statusMsg}
  <div class="glass-notice glass-notice--success" role="status" style="margin-top: var(--glass-space-4);">{statusMsg}</div>
{/if}

<Card heading="Users">
  {#if loading && admins.length === 0}
    <Skeleton lines={5} label="Loading Company users" />
  {:else if admins.length === 0}
    <EmptyState
      title="No users yet"
      detail={canManage ? `Use Add user to create the first sign in for ${clientName}.` : `No one has been given access to ${clientName} yet.`}
    />
  {:else}
    <Table
      columns={[
        { key: 'name', label: 'Name' },
        { key: 'email', label: 'Email' },
        { key: 'role', label: 'Role' },
        { key: 'access', label: 'Console access' },
        { key: 'actions', label: 'Actions' },
      ]}
      {rows}
      caption="Company users with name, email, role, console access, and actions"
    >
      {#snippet cell(row, col)}
        {#if col === 'name'}
          <strong>{row.name}</strong>
          {#if row.isCurrent}<span class="glass-text-muted"> (you)</span>{/if}
        {:else if col === 'role'}
          <StatusPill tone="protected">{row.role}</StatusPill>
        {:else if col === 'access'}
          <StatusPill tone={row.disabled ? 'danger' : 'protected'}>{row.access}</StatusPill>
        {:else if col === 'actions'}
          {#if row.canChangeRole || row.canDisable}
            <div class="glass-action-row">
              {#if row.canChangeRole}
                <Button variant="secondary" size="sm" onclick={() => openRoleDialogById(String(row.id))}>
                  Change role
                </Button>
              {/if}
              {#if row.canDisable}
                <Button
                  variant="secondary"
                  size="sm"
                  loading={disablingId === String(row.id)}
                  onclick={() => disableById(String(row.id))}
                >
                  Disable
                </Button>
              {/if}
            </div>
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

{#if pendingInvites.length > 0}
  <Card heading="Pending invitations">
    <Table
      columns={[
        { key: 'email', label: 'Email' },
        { key: 'role', label: 'Role' },
        { key: 'expires', label: 'Expires', nowrap: true },
      ]}
      rows={pendingInvites.map((inv) => ({
        id: inv.id,
        email: inv.email,
        role: roleLabel(inv.role),
        expires: inv.expires_at,
      }))}
      caption="Pending invitations for your Company with email, role, and expiry"
    >
      {#snippet cell(row, col)}
        {#if col === 'email'}
          <strong>{row.email}</strong>
        {:else if col === 'expires'}
          {new Date(String(row.expires ?? '')).toLocaleString()}
        {:else}
          {row[col] ?? ''}
        {/if}
      {/snippet}
    </Table>
  </Card>
{/if}

<Modal open={showAddUser} title="Add user" onclose={closeAddUser}>
  <form onsubmit={handleAddUser} style="display: flex; flex-direction: column; gap: var(--glass-space-4);">
    <p class="glass-text-secondary">Create a sign in for {clientName}. They can only see your Company.</p>
    {#if addErr}
      <div class="glass-notice glass-notice--warning" role="alert">{addErr}</div>
    {/if}
    <Input
      id="client-user-email"
      label="Email address"
      type="email"
      required
      placeholder="name@example.com"
      bind:value={newEmail}
      autocomplete="off"
      maxlength={254}
      disabled={addSaving}
      tip="The email address this person uses to sign in."
    />
    <Input
      id="client-user-name"
      label="Display name"
      required
      placeholder="Alex Rivera"
      bind:value={newDisplayName}
      maxlength={128}
      disabled={addSaving}
      tip="The name shown to other administrators."
    />
    <Select
      id="client-user-role"
      label="Role"
      options={roleCatalog.map((item) => ({ value: item.id, label: item.label }))}
      bind:value={newRole}
      required
      disabled={addSaving}
      help={roleDescription(newRole)}
      tip="Choose the least access this person needs."
    />
    <div class="client-user-toggle-row">
      <Toggle
        id="client-user-console-access"
        label="Console access"
        bind:checked={newConsoleAccess}
        disabled={addSaving}
        help="When on, this person can sign in with the password below."
      />
      <InfoTip text="Turn this off to keep the user record without allowing sign in. You can turn access on later." />
    </div>
    {#if newConsoleAccess}
      <Input
        id="client-user-password"
        label="Password"
        type="password"
        required
        bind:value={newPassword}
        autocomplete="new-password"
        minlength={12}
        maxlength={128}
        disabled={addSaving}
        help="At least 12 characters."
        tip="The first password for this user. They can change it after signing in."
      />
    {/if}
    <div class="glass-action-row" style="justify-content: flex-end;">
      <Button variant="secondary" onclick={closeAddUser} disabled={addSaving}>Cancel</Button>
      <Button type="submit" loading={addSaving} disabled={addSaving}>
        {addSaving ? 'Adding user...' : 'Add user'}
      </Button>
    </div>
  </form>
</Modal>

<Modal open={editingUser !== null} title="Change role" onclose={closeRoleDialog}>
  {#if editingUser}
    <form onsubmit={handleChangeRole} style="display: flex; flex-direction: column; gap: var(--glass-space-4);">
      <p class="glass-text-secondary">
        Choose the access {editingUser.display_name || editingUser.email} needs for {clientName}.
      </p>
      {#if editErr}
        <div class="glass-notice glass-notice--warning" role="alert">{editErr}</div>
      {/if}
      <Select
        id="client-user-edit-role"
        label="Role"
        options={roleCatalog.map((item) => ({ value: item.id, label: item.label }))}
        bind:value={editRole}
        required
        disabled={editSaving}
        help={roleDescription(editRole)}
        tip="Choose the least access this person needs."
      />
      <div class="glass-action-row" style="justify-content: flex-end;">
        <Button variant="secondary" onclick={closeRoleDialog} disabled={editSaving}>Cancel</Button>
        <Button type="submit" loading={editSaving} disabled={editSaving}>
          {editSaving ? 'Saving role...' : 'Save role'}
        </Button>
      </div>
    </form>
  {/if}
</Modal>

<style>
  .client-user-toggle-row {
    display: flex;
    align-items: center;
    gap: var(--glass-space-2);
  }
  .glass-text-secondary { color: var(--glass-text-secondary); font-size: var(--glass-type-sm); }
</style>
