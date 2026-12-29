<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import type { Snippet } from 'svelte';

  interface Props {
    title: string;
    detail?: string;
    updatedLabel?: string;
    userEmail?: string;
    userMenuOpen?: boolean;
    onUserMenuToggle?: () => void;
    onAccountClick?: () => void;
    onSignOut?: () => void;
    children?: Snippet;
    class?: string;
  }

  let {
    title,
    detail,
    updatedLabel,
    userEmail,
    userMenuOpen = false,
    onUserMenuToggle,
    onAccountClick,
    onSignOut,
    children,
    class: className = '',
  }: Props = $props();
</script>

<header class="glass-topbar {className}">
  <div class="glass-page-header" style="flex: 1;">
    <h1 class="glass-page-header__title">{title}</h1>
    {#if detail}
      <p class="glass-page-header__detail">{detail}</p>
    {/if}
  </div>

  <div class="glass-topbar__controls">
    {#if updatedLabel}
      <span class="glass-topbar__updated">{updatedLabel}</span>
    {/if}

    {@render children?.()}

    {#if userEmail}
      <div class="glass-topbar__user-menu">
        <button
          type="button"
          class="glass-topbar__user-btn"
          onclick={onUserMenuToggle}
          aria-expanded={userMenuOpen}
          aria-haspopup="true"
        >
          {userEmail}
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="18 15 12 9 6 15"/></svg>
        </button>

        {#if userMenuOpen}
          <div class="glass-topbar__user-menu-panel" role="menu">
            <button type="button" class="glass-topbar__user-menu-item" role="menuitem" onclick={onAccountClick}>My account</button>
            <button type="button" class="glass-topbar__user-menu-item" role="menuitem" onclick={onSignOut}>Sign out</button>
          </div>
        {/if}
      </div>
    {/if}
  </div>
</header>