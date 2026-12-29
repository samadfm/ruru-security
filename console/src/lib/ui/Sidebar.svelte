<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import RuruLogo from '../RuruLogo.svelte';
  import { Button } from './index';
  import { showToast } from './toastStore.svelte';

  interface NavItem {
    key: string;
    id: string;
    label: string;
    iconPath: string;
    badge?: 'Preview' | 'Beta';
    active?: boolean;
    disabled?: boolean;
    onclick?: () => void;
  }

  interface Props {
    items: NavItem[];
    protectedItems?: NavItem[];
    settingsItems?: NavItem[];
    brandTitle?: string;
    brandSubtitle?: string;
    version?: string;
    class?: string;
  }

  let { items = [], protectedItems = [], settingsItems = [], brandTitle, brandSubtitle, version = '0.1.0', class: className = '' }: Props = $props();

  function copyVersion() {
    navigator.clipboard.writeText(version);
    showToast('Copied Ruru version ' + version + ' to the clipboard. Quote it when you ask for support.', 'good');
  }
</script>

<aside class="glass-sidebar {className}" aria-label="Primary navigation">
  <div class="glass-sidebar__brand">
    <RuruLogo size={46} />
    <div>
      <p class="glass-sidebar__title">{brandTitle ?? 'Ruru'}</p>
      {#if brandSubtitle}
        <p class="glass-sidebar__subtitle">{brandSubtitle}</p>
      {/if}
    </div>
  </div>

  <nav class="glass-sidebar__nav">
    <ul role="list" style="list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: var(--glass-space-1);">
      {#each items as item (item.key)}
        <li>
          <button
            type="button"
            class="glass-sidebar__item"
            aria-current={item.active ? 'page' : undefined}
            aria-disabled={item.disabled}
            disabled={item.disabled}
            onclick={item.onclick}
          >
            <svg class="glass-sidebar__icon" viewBox="0 0 24 24" width="20" height="20" aria-hidden="true">
              <path d={item.iconPath} fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" />
            </svg>
            <span>{item.label}</span>
            {#if item.badge}
              <span class="glass-sidebar__badge glass-badge--{item.badge.toLowerCase()}">{item.badge}</span>
            {/if}
          </button>
        </li>
      {/each}
    </ul>

    {#if protectedItems.length}
      <div class="glass-sidebar__group-label">Protection</div>
      <ul role="list" style="list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: var(--glass-space-1);">
        {#each protectedItems as item (item.key)}
          <li>
            <button
              type="button"
              class="glass-sidebar__item"
              aria-current={item.active ? 'page' : undefined}
              aria-disabled={item.disabled}
              disabled={item.disabled}
              onclick={item.onclick}
            >
              <svg class="glass-sidebar__icon" viewBox="0 0 24 24" width="20" height="20" aria-hidden="true">
                <path d={item.iconPath} fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" />
              </svg>
              <span>{item.label}</span>
              {#if item.badge}
                <span class="glass-sidebar__badge glass-badge--{item.badge.toLowerCase()}">{item.badge}</span>
              {/if}
            </button>
          </li>
        {/each}
      </ul>
    {/if}

    {#if settingsItems.length}
      <div class="glass-sidebar__group-label">Settings</div>
      <ul role="list" style="list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: var(--glass-space-1);">
        {#each settingsItems as item (item.key)}
          <li>
            <button
              type="button"
              class="glass-sidebar__item"
              aria-current={item.active ? 'page' : undefined}
              aria-disabled={item.disabled}
              disabled={item.disabled}
              onclick={item.onclick}
            >
              <svg class="glass-sidebar__icon" viewBox="0 0 24 24" width="20" height="20" aria-hidden="true">
                <path d={item.iconPath} fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" />
              </svg>
              <span>{item.label}</span>
            </button>
          </li>
        {/each}
      </ul>
    {/if}
  </nav>

  <div class="glass-sidebar__footer">
    <div>Version {version}</div>
    <Button variant="ghost" size="sm" class="mt-16" onclick={copyVersion}>Copy version</Button>
  </div>
</aside>

<style>
  .mt-16 { margin-top: var(--glass-space-5); }
</style>