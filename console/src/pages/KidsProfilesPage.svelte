<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { Button, Input, Select, Modal, Toggle, Skeleton, Badge, Card } from '../lib/ui';
  import { ruruApi, type ApiKidsProfile, type ApiDevice } from '../lib/api';

  interface Props {
    tenantId: string;
    tenantName: string;
    onBack: () => void;
  }

  let { tenantId, tenantName, onBack }: Props = $props();

  let loading = $state(true);
  let devices = $state<ApiDevice[]>([]);
  let selectedDeviceId = $state('');
  let profiles = $state<ApiKidsProfile[]>([]);
  let error = $state('');
  let busy = $state(false);
  let showCreateModal = $state(false);
  let editingProfile = $state<ApiKidsProfile | null>(null);

  // Form state
  let form = $state({
    device_id: '',
    windows_user: '',
    display_name: '',
    birth_year: '',
    web_policy_mode: 'block' as 'off' | 'audit' | 'block',
    block_categories: [] as string[],
    allow_list: '' as string,
    block_list: '' as string,
    safe_search: true,
    youtube_restrict: true,
  });

  const webCategories = [
    { id: 'adult', label: 'Adult content' },
    { id: 'gambling', label: 'Gambling' },
    { id: 'social_media', label: 'Social media' },
    { id: 'video_streaming', label: 'Video streaming' },
    { id: 'gaming', label: 'Gaming' },
    { id: 'file_sharing', label: 'File sharing' },
    { id: 'malware', label: 'Malware sites' },
    { id: 'phishing', label: 'Phishing' },
  ];

  const policyModes = [
    { value: 'off', label: 'Off (no filtering)' },
    { value: 'audit', label: 'Audit (log only)' },
    { value: 'block', label: 'Block (enforce)' },
  ];

  async function loadData(): Promise<void> {
    loading = true;
    error = '';
    try {
      const [devRes] = await Promise.all([
        ruruApi.listDevices(tenantId),
      ]);
      devices = devRes.devices ?? [];
      if (devices.length > 0 && !selectedDeviceId) {
        selectedDeviceId = devices[0]!.id;
      }
      if (selectedDeviceId) {
        await loadProfiles();
      }
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to load data.';
    } finally {
      loading = false;
    }
  }

  async function loadProfiles(): Promise<void> {
    try {
      const res = await ruruApi.listKidsProfiles(tenantId, selectedDeviceId);
      profiles = res.profiles ?? [];
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to load profiles.';
    }
  }

  function openCreateModal(): void {
    editingProfile = null;
    form = {
      device_id: selectedDeviceId,
      windows_user: '',
      display_name: '',
      birth_year: '',
      web_policy_mode: 'block',
      block_categories: ['adult', 'gambling', 'social_media'],
      allow_list: '',
      block_list: '',
      safe_search: true,
      youtube_restrict: true,
    };
    showCreateModal = true;
  }

  function openEditModal(profile: ApiKidsProfile): void {
    editingProfile = profile;
    form = {
      device_id: profile.device_id,
      windows_user: profile.windows_user,
      display_name: profile.display_name,
      birth_year: profile.birth_year?.toString() ?? '',
      web_policy_mode: profile.web_policy_mode,
      block_categories: profile.block_categories ?? [],
      allow_list: profile.allow_list.join('\n'),
      block_list: profile.block_list.join('\n'),
      safe_search: profile.safe_search,
      youtube_restrict: profile.youtube_restrict,
    };
    showCreateModal = true;
  }

  function closeModal(): void {
    showCreateModal = false;
    editingProfile = null;
  }

  async function submitForm(): Promise<void> {
    busy = true;
    error = '';
    try {
      const payload = {
        device_id: form.device_id,
        windows_user: form.windows_user,
        display_name: form.display_name,
        birth_year: form.birth_year ? parseInt(form.birth_year, 10) : undefined,
        web_policy_mode: form.web_policy_mode,
        block_categories: form.block_categories,
        allow_list: form.allow_list.split('\n').map(s => s.trim()).filter(Boolean),
        block_list: form.block_list.split('\n').map(s => s.trim()).filter(Boolean),
        safe_search: form.safe_search,
        youtube_restrict: form.youtube_restrict,
      };
      if (editingProfile) {
        await ruruApi.updateKidsProfile(tenantId, editingProfile.id, payload);
      } else {
        await ruruApi.createKidsProfile(tenantId, payload);
      }
      closeModal();
      await loadProfiles();
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to save profile.';
    } finally {
      busy = false;
    }
  }

  async function deleteProfile(profile: ApiKidsProfile): Promise<void> {
    if (!confirm(`Delete profile "${profile.display_name}"? This cannot be undone.`)) {
      return;
    }
    busy = true;
    try {
      await ruruApi.deleteKidsProfile(tenantId, profile.id);
      await loadProfiles();
    } catch (err) {
      error = err instanceof Error ? err.message : 'Failed to delete profile.';
    } finally {
      busy = false;
    }
  }

  function toggleCategory(cat: string): void {
    if (form.block_categories.includes(cat)) {
      form.block_categories = form.block_categories.filter(c => c !== cat);
    } else {
      form.block_categories = [...form.block_categories, cat];
    }
  }

  function getModeBadge(mode: string): 'protected' | 'warning' | 'default' {
    if (mode === 'block') return 'protected';
    if (mode === 'audit') return 'warning';
    return 'default';
  }

  function getModeText(mode: string): string {
    if (mode === 'block') return 'Blocking';
    if (mode === 'audit') return 'Audit only';
    return 'Disabled';
  }

  onMount(() => {
    void loadData();
  });
</script>

<div class="glass-content" style="max-width: 900px; margin: 0 auto;">
  <div class="glass-action-row" style="align-items: center; gap: var(--glass-space-3); margin-bottom: var(--glass-space-6);">
    <Button variant="ghost" size="sm" onclick={onBack}>
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <path d="M19 12H5M12 19l-7-7 7-7" />
      </svg>
      Back
    </Button>
    <div>
      <h1 style="margin: 0; font-size: var(--glass-type-2xl); font-weight: var(--glass-weight-semibold); color: var(--glass-text-primary);">Web filtering profiles</h1>
      <p style="margin: 2px 0 0; font-size: var(--glass-type-base); color: var(--glass-text-secondary);">{tenantName}</p>
    </div>
  </div>

  {#if loading}
    <div style="display: flex; flex-direction: column; align-items: center; justify-content: center; min-height: 300px; gap: var(--glass-space-4); color: var(--glass-text-secondary);" aria-busy="true">
      <Skeleton lines={8} label="Loading web filtering profiles" />
    </div>
  {:else if error}
    <div class="glass-notice glass-notice--warning" role="alert">{error}</div>
  {:else}
      <Card heading="Web filtering per Windows user" subheading="Create a web filtering profile for each Windows user account. Rules apply when that user signs in on the selected device.">
      <div style="margin-bottom: var(--glass-space-6);">
        <label for="device-select" style="display: block; font-size: var(--glass-type-sm); font-weight: var(--glass-weight-medium); color: var(--glass-text-secondary); margin-bottom: var(--glass-space-1);">Device</label>
        <Select
          id="device-select"
          label="Device"
          options={devices.map((dev) => ({ value: dev.id, label: `${dev.hostname} (${dev.os_name} ${dev.os_version})` }))}
          bind:value={selectedDeviceId}
          onchange={loadProfiles}
        />
      </div>

      {#if profiles.length === 0}
        <div style="display: flex; flex-direction: column; align-items: center; justify-content: center; padding: var(--glass-space-10); text-align: center; color: var(--glass-text-secondary);">
          <svg width="64" height="64" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" style="margin-bottom: var(--glass-space-4);">
            <path d="M12 4.5C7 4.5 2.73 7.61 1 12c1.73 4.39 6 7.5 11 7.5s9.27-3.11 11-7.5c-1.73-4.39-6-7.5-11-7.5zM12 17c-2.76 0-5-2.24-5-5s2.24-5 5-5 5 2.24 5 5-2.24 5-5 5zm0-8c-1.66 0-3 1.34-3 3s1.34 3 3 3 3-1.34 3-3-1.34-3-3-3z" opacity="0.3" />
          </svg>
          <h2 style="margin: 0 0 var(--glass-space-2); font-size: var(--glass-type-lg); font-weight: var(--glass-weight-semibold); color: var(--glass-text-primary);">No profiles yet</h2>
          <p style="margin: 0 0 var(--glass-space-6); font-size: var(--glass-type-base); color: var(--glass-text-secondary);">Create a web filtering profile for each Windows user account.</p>
          <Button variant="primary" onclick={openCreateModal}>Add profile</Button>
        </div>
      {:else}
        <div style="display: grid; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); gap: var(--glass-space-4);">
          {#each profiles as profile (profile.id)}
            <div class="glass-surface-dense glass-surface-sm" style="padding: var(--glass-space-4); border-radius: var(--glass-radius-md); border: 1px solid transparent; background-image: var(--glass-border); background-origin: border-box;">
              <div style="display: flex; gap: var(--glass-space-3); margin-bottom: var(--glass-space-4);">
                <div style="width: 48px; height: 48px; border-radius: 50%; background: var(--glass-surface-fill-hover); color: var(--glass-text-primary); display: flex; align-items: center; justify-content: center; font-size: var(--glass-type-lg); font-weight: var(--glass-weight-semibold); flex-shrink: 0;">
                  {profile.display_name.charAt(0).toUpperCase()}
                </div>
                <div>
                  <h3 style="margin: 0 0 4px; font-size: var(--glass-type-base); font-weight: var(--glass-weight-semibold); color: var(--glass-text-primary);">{profile.display_name}</h3>
                  <p style="margin: 0; font-size: var(--glass-type-sm); color: var(--glass-text-secondary);">Windows user: <code style="background: var(--glass-surface-fill-dense); padding: 1px 4px; border-radius: var(--glass-radius-sm); font-size: var(--glass-type-xs);">{profile.windows_user}</code></p>
                  {#if profile.birth_year}
                    <p style="margin: 4px 0 0; font-size: var(--glass-type-sm); color: var(--glass-text-secondary);">Birth year: {profile.birth_year}</p>
                  {/if}
                </div>
              </div>
              <div style="display: flex; flex-direction: column; gap: var(--glass-space-3); margin-bottom: var(--glass-space-4);">
                <Badge tone={getModeBadge(profile.web_policy_mode)}>{getModeText(profile.web_policy_mode)}</Badge>
                {#if profile.block_categories.length > 0}
                  <div style="display: flex; flex-wrap: wrap; gap: var(--glass-space-1);">
                    {#each profile.block_categories as cat (cat)}
                      <span style="font-size: var(--glass-type-xs); padding: 2px 8px; background: var(--glass-surface-fill-dense); border-radius: var(--glass-radius-sm); color: var(--glass-text-secondary);">{cat}</span>
                    {/each}
                  </div>
                {/if}
                <div style="display: flex; flex-wrap: wrap; gap: var(--glass-space-2);">
                  {#if profile.safe_search}
                    <span style="font-size: var(--glass-type-xs); padding: 2px 8px; background: var(--glass-status-protected-bg); border: 1px solid var(--glass-status-protected-border); color: var(--glass-status-protected); border-radius: var(--glass-radius-sm);" title="SafeSearch enforced">🔒 SafeSearch</span>
                  {/if}
                  {#if profile.youtube_restrict}
                    <span style="font-size: var(--glass-type-xs); padding: 2px 8px; background: var(--glass-status-protected-bg); border: 1px solid var(--glass-status-protected-border); color: var(--glass-status-protected); border-radius: var(--glass-radius-sm);" title="YouTube Restricted Mode">▶️ YouTube Restricted</span>
                  {/if}
                </div>
              </div>
              <div style="display: flex; gap: var(--glass-space-2); padding-top: var(--glass-space-4); border-top: 1px solid rgba(255,255,255,0.08);">
                <Button variant="secondary" size="sm" onclick={() => openEditModal(profile)}>Edit</Button>
                <Button variant="danger" size="sm" onclick={() => deleteProfile(profile)}>Delete</Button>
              </div>
            </div>
          {/each}
        </div>
        <div style="margin-top: var(--glass-space-6); padding-top: var(--glass-space-4); border-top: 1px solid rgba(255,255,255,0.08);">
          <Button variant="primary" onclick={openCreateModal}>Add another profile</Button>
        </div>
      {/if}
    </Card>
  {/if}

  <Modal open={showCreateModal} onclose={closeModal} title={editingProfile ? 'Edit profile' : 'Create profile'}>
    <form class="profile-form" onsubmit={submitForm} style="display: flex; flex-direction: column; gap: var(--glass-space-4);">
      <Input
        id="profile-device"
        label="Device"
        type="text"
        value={devices.find(d => d.id === form.device_id)?.hostname || ''}
        disabled
      />
      <Input
        id="profile-windows-user"
        label="Windows user name"
        required
        help="Exact Windows user account name (case-sensitive)"
        bind:value={form.windows_user}
        disabled={editingProfile !== null}
      />
      <Input
        id="profile-display-name"
        label="Display name"
        required
        bind:value={form.display_name}
      />
      <Input
        id="profile-birth-year"
        label="Birth year (optional)"
        type="number"
        min="1900"
        max={new Date().getFullYear()}
        bind:value={form.birth_year}
      />
      <div style="display: flex; flex-direction: column; gap: var(--glass-space-1);">
        <Select
          id="profile-web-policy-mode"
          label="Web filtering mode"
          bind:value={form.web_policy_mode}
          options={policyModes}
        />
      </div>
      <div style="display: flex; flex-direction: column; gap: var(--glass-space-1);">
        <span id="block-categories-label" style="font-size: var(--glass-type-sm); font-weight: var(--glass-weight-medium); color: var(--glass-text-secondary);">Block categories</span>
        <div aria-labelledby="block-categories-label" style="display: grid; grid-template-columns: repeat(auto-fill, minmax(160px, 1fr)); gap: var(--glass-space-2);">
          {#each webCategories as cat (cat.id)}
            <label style="display: flex; align-items: center; gap: var(--glass-space-2); font-size: var(--glass-type-base); cursor: pointer;">
              <input
                type="checkbox"
                checked={form.block_categories.includes(cat.id)}
                onchange={() => toggleCategory(cat.id)}
              />
              {cat.label}
            </label>
          {/each}
        </div>
      </div>
      <Input
        id="profile-allow-list"
        label="Allow list (one domain per line)"
        type="textarea"
        bind:value={form.allow_list}
      />
      <Input
        id="profile-block-list"
        label="Block list (one domain per line)"
        type="textarea"
        bind:value={form.block_list}
      />
      <div style="display: flex; flex-direction: column; gap: var(--glass-space-1);">
        <Toggle
          id="profile-safe-search"
          label="Enforce SafeSearch on supported search engines and video sites"
          bind:checked={form.safe_search}
        />
      </div>
      <div style="display: flex; flex-direction: column; gap: var(--glass-space-1);">
        <Toggle
          id="profile-youtube-restrict"
          label="YouTube Restricted Mode"
          bind:checked={form.youtube_restrict}
        />
      </div>
      <div style="display: flex; justify-content: flex-end; gap: var(--glass-space-3); margin-top: var(--glass-space-4); padding-top: var(--glass-space-4); border-top: 1px solid rgba(255,255,255,0.08);">
        <Button type="button" variant="secondary" onclick={closeModal}>Cancel</Button>
        <Button type="submit" variant="primary" loading={busy}>
          {editingProfile ? 'Save changes' : 'Create profile'}
        </Button>
      </div>
    </form>
  </Modal>
</div>

<style>
  .profile-form {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-4);
    margin-top: var(--glass-space-3);
  }
</style>
