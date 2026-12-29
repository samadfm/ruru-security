import { escapeHtml } from '../shared/ui';

function getSafeHttpUrl(raw?: string): URL | null {
  if (!raw) return null;
  try {
    const url = new URL(raw);
    if (url.protocol === 'https:') {
      return url;
    }
    if (
      url.protocol === 'http:' &&
      (url.hostname === 'localhost' || url.hostname === '127.0.0.1')
    ) {
      return url;
    }
  } catch {
    // Ignore invalid URLs
  }
  return null;
}

interface VaultItem {
  id: string;
  type: string;
  title: string;
  username?: string;
  password?: string;
  url?: string;
  totp_secret?: string;
  notes?: string;
  card?: any;
  identity?: any;
  created_at: number;
  updated_at: number;
}

interface VaultHeader {
  id: string;
  client_id?: string;
}

interface ToastMessage {
  id: number;
  message: string;
  type: 'success' | 'error' | 'info' | 'warning';
}

interface WatchtowerItemResult {
  itemId: string;
  title: string;
  username?: string;
  url?: string;
  leaked: boolean;
  breachCount: number;
  reused: boolean;
  weak: boolean;
  weakReasons: string[];
}

interface WatchtowerReport {
  items: WatchtowerItemResult[];
  leakedCount: number;
  reusedCount: number;
  weakCount: number;
  lastRun: number;
}

interface AppState {
  locked: boolean;
  vaultHeaderId: string | null;
  vaultHeaders: VaultHeader[];
  items: VaultItem[];
  filteredItems: VaultItem[];
  searchQuery: string;
  activeTab: 'personal' | 'shared' | 'watchtower';
  showAddItem: boolean;
  editingItem: VaultItem | null;
  toasts: ToastMessage[];
  autoLockMinutes: number;
  isLoading: boolean;
  errorMessage: string;
  watchtowerReport: WatchtowerReport | null;
  watchtowerLoading: boolean;
}

const state: AppState = {
  locked: true,
  vaultHeaderId: null,
  vaultHeaders: [],
  items: [],
  filteredItems: [],
  searchQuery: '',
  activeTab: 'personal',
  showAddItem: false,
  editingItem: null,
  toasts: [],
  autoLockMinutes: 15,
  isLoading: true,
  errorMessage: '',
  watchtowerReport: null,
  watchtowerLoading: false,
};

let toastId = 0;

const app = document.getElementById('app')!;

// nosemgrep: ruru-ts-unsafe-dom - static UI templates rendered via innerHTML, escapeHtml used for user data
function render(): void {
  // nosemgrep: ruru-ts-unsafe-dom - static template with renderHeader/renderLockedView/renderUnlockedView/renderToasts
  app.innerHTML = `
    <div class="flex flex-1 flex-col">
      ${renderHeader()}
      ${state.locked ? renderLockedView() : renderUnlockedView()}
    </div>
    ${renderToasts()}
  `;
  attachEventListeners();
}

function renderHeader(): string {
  return `
    <div class="card-header">
      <div class="flex items-center gap-2">
        <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <rect x="3" y="11" width="18" height="11" rx="2" ry="2"/>
          <path d="M7 11V7a5 5 0 0 1 10 0v4"/>
        </svg>
        <span class="card-title">Ruru Vault</span>
      </div>
      ${
        !state.locked
          ? `
        <div class="flex items-center gap-1">
          <button id="btn-lock" class="btn btn-ghost btn-icon" title="Lock vault">
            <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <rect x="3" y="11" width="18" height="11" rx="2" ry="2"/>
              <path d="M7 11V7a5 5 0 0 1 10 0v4"/>
            </svg>
          </button>
          <button id="btn-settings" class="btn btn-ghost btn-icon" title="Settings">
            <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <circle cx="12" cy="12" r="3"/>
              <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"/>
            </svg>
          </button>
        </div>
      `
          : ''
      }
    </div>
  `;
}

function renderLockedView(): string {
  return `
    <div class="flex-1 flex flex-col items-center justify-center p-4">
      <svg class="icon" style="width: 64px; height: 64px; color: var(--ui-neutral-400);" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
        <rect x="3" y="11" width="18" height="11" rx="2" ry="2"/>
        <path d="M7 11V7a5 5 0 0 1 10 0v4"/>
      </svg>
      <h2 class="mt-3 font-semibold text-center">Vault Locked</h2>
      <p class="text-muted text-sm text-center mt-1">Enter your master password to unlock</p>
      ${state.errorMessage ? `<div class="mt-3 text-sm text-center" style="color: var(--ui-danger);">${escapeHtml(state.errorMessage)}</div>` : ''}
      <form id="unlock-form" class="mt-4 w-full max-w-xs">
        <div class="mb-3">
          <label class="label" for="master-password">Master Password</label>
          <input type="password" id="master-password" class="input" placeholder="Enter master password" autocomplete="off" required autofocus>
        </div>
        <button type="submit" class="btn btn-primary w-full" ${state.isLoading ? 'disabled' : ''}>
          ${state.isLoading ? '<span class="spinner"></span> Unlocking...' : 'Unlock Vault'}
        </button>
      </form>
      <div class="mt-3 text-center">
        <button id="btn-recovery" class="btn btn-ghost btn-sm">Recover with recovery key</button>
      </div>
      <div class="mt-4 text-center">
        <button id="btn-login" class="btn btn-secondary btn-sm">Sign in to Ruru Server</button>
      </div>
    </div>
  `;
}

function renderUnlockedView(): string {
  if (state.activeTab === 'watchtower') {
    return renderWatchtowerView();
  }
  return `
    <div class="flex-1 flex flex-col overflow-hidden">
      ${state.vaultHeaders.length > 1 ? renderVaultTabs() : ''}
      <div class="flex-1 overflow-y-auto p-3">
        ${renderSearch()}
        ${state.filteredItems.length === 0 ? renderEmptyState() : renderItemList()}
      </div>
      <div class="p-3 border-t" style="border-color: var(--ui-neutral-200);">
        <div class="flex items-center justify-between">
          <span class="text-sm text-muted">${state.items.filter(i => !i.notes?.includes('deleted')).length} items</span>
          <button id="btn-add-item" class="btn btn-primary btn-sm">Add Item</button>
        </div>
      </div>
    </div>
  `;
}

function renderVaultTabs(): string {
  const personalCount = state.vaultHeaders.filter(h => !h.client_id).length;
  const sharedCount = state.vaultHeaders.filter(h => h.client_id).length;
  const leakedCount = state.watchtowerReport?.leakedCount ?? 0;
  const reusedCount = state.watchtowerReport?.reusedCount ?? 0;
  const weakCount = state.watchtowerReport?.weakCount ?? 0;
  const watchtowerTotal = leakedCount + reusedCount + weakCount;
  return `
    <div class="tabs px-3">
      <button class="tab ${state.activeTab === 'personal' ? 'tab-active' : ''}" data-tab="personal">
        Personal <span class="badge badge-gray ml-1">${personalCount}</span>
      </button>
      <button class="tab ${state.activeTab === 'shared' ? 'tab-active' : ''}" data-tab="shared">
        Shared <span class="badge badge-gray ml-1">${sharedCount}</span>
      </button>
      <button class="tab ${state.activeTab === 'watchtower' ? 'tab-active' : ''}" data-tab="watchtower">
        Watchtower <span class="badge ${watchtowerTotal > 0 ? 'badge-danger' : 'badge-gray'} ml-1">${watchtowerTotal}</span>
      </button>
    </div>
  `;
}

function renderSearch(): string {
  return `
    <div class="mb-3 relative">
      <svg class="icon" style="position: absolute; left: 12px; top: 50%; transform: translateY(-50%); color: var(--ui-neutral-500);" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
        <circle cx="11" cy="11" r="8"/>
        <path d="M21 21l-4.35-4.35"/>
      </svg>
      <input type="search" id="search-input" class="input pl-10" placeholder="Search vault items..." value="${escapeHtml(state.searchQuery)}">
    </div>
  `;
}

function renderEmptyState(): string {
  const isSearching = state.searchQuery.length > 0;
  return `
    <div class="empty-state">
      <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
        <rect x="3" y="11" width="18" height="11" rx="2" ry="2"/>
        <path d="M7 11V7a5 5 0 0 1 10 0v4"/>
      </svg>
      <h3 class="font-medium">${isSearching ? 'No matches found' : 'No items in this vault'}</h3>
      <p class="text-sm text-muted mt-1">
        ${isSearching ? 'Try a different search term' : 'Add your first password, note, or card'}
      </p>
      ${!isSearching ? '<button id="btn-add-first" class="btn btn-primary mt-3">Add Item</button>' : ''}
    </div>
  `;
}

function renderItemList(): string {
  const typeIcons: Record<string, string> = {
    password:
      '<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
    note: '<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>',
    card: '<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="1" y="4" width="22" height="16" rx="2" ry="2"/><line x1="1" y1="10" x2="23" y2="10"/></svg>',
    identity:
      '<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>',
    totp: '<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>',
  };

  const typeLabels: Record<string, string> = {
    password: 'Login',
    note: 'Secure Note',
    card: 'Card',
    identity: 'Identity',
    totp: 'TOTP',
  };

  return `
    <ul class="list">
      ${state.filteredItems
        .map(
          item => `
        <li class="list-item ${state.editingItem?.id === item.id ? 'list-item-selected' : ''}" data-item-id="${item.id}">
          <span class="icon" style="color: var(--ui-primary);">${typeIcons[item.type] || typeIcons.password}</span>
          <div class="flex-1 min-w-0 ml-3">
            <div class="flex items-center gap-2">
              <span class="font-medium truncate flex-1">${escapeHtml(item.title)}</span>
              <span class="badge badge-gray">${typeLabels[item.type] || item.type}</span>
            </div>
            <div class="text-sm text-muted truncate">${item.username ? escapeHtml(item.username) : item.notes ? escapeHtml(item.notes) : 'No details'}</div>
          </div>
          <div class="flex items-center gap-1">
            ${
              item.totp_secret
                ? `<button class="btn btn-ghost btn-icon btn-sm" data-action="totp" data-item-id="${item.id}" title="Copy TOTP code">
              <svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>
            </button>`
                : ''
            }
            ${
              item.password
                ? `<button class="btn btn-ghost btn-icon btn-sm" data-action="copy-password" data-item-id="${item.id}" title="Copy password">
              <svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
            </button>`
                : ''
            }
            ${
              item.username
                ? `<button class="btn btn-ghost btn-icon btn-sm" data-action="copy-username" data-item-id="${item.id}" title="Copy username">
              <svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
            </button>`
                : ''
            }
            <button class="btn btn-ghost btn-icon btn-sm" data-action="edit" data-item-id="${item.id}" title="Edit">
              <svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg>
            </button>
            <button class="btn btn-ghost btn-icon btn-sm" data-action="delete" data-item-id="${item.id}" title="Delete">
              <svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>
            </button>
          </div>
        </li>
      `
        )
        .join('')}
    </ul>
  `;
}

function renderWatchtowerView(): string {
  const report = state.watchtowerReport;
  const loading = state.watchtowerLoading;

  if (loading) {
    return `
      <div class="flex-1 flex flex-col items-center justify-center p-4">
        <svg class="icon animate-spin" style="width: 48px; height: 48px; color: var(--ui-primary);" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <circle cx="12" cy="12" r="10"/>
          <path d="M12 6v6l4 2"/>
        </svg>
        <h3 class="mt-3 font-medium text-center">Checking passwords...</h3>
        <p class="text-sm text-muted text-center mt-1">This may take a moment</p>
      </div>
    `;
  }

  if (!report) {
    return `
      <div class="flex-1 flex flex-col items-center justify-center p-4">
        <svg class="icon" style="width: 64px; height: 64px; color: var(--ui-neutral-400);" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
          <circle cx="12" cy="12" r="10"/>
          <path d="M12 6v6l4 2"/>
        </svg>
        <h3 class="mt-3 font-semibold text-center">Watchtower</h3>
        <p class="text-sm text-muted text-center mt-1">Run a check to scan your passwords for breaches, reuse, and weakness</p>
        <button id="btn-run-watchtower" class="btn btn-primary mt-4">Run Check</button>
        <p class="text-xs text-muted text-center mt-2">Uses k-anonymity: only first 5 chars of SHA-1 hash leave your device</p>
      </div>
    `;
  }

  const leakedItems = report.items.filter(r => r.leaked);
  const reusedItems = report.items.filter(r => r.reused);
  const weakItems = report.items.filter(r => r.weak);

  const lastRunStr = report.lastRun ? new Date(report.lastRun).toLocaleString() : 'Never';

  return `
    <div class="flex-1 flex flex-col overflow-hidden">
      ${state.vaultHeaders.length > 1 ? renderVaultTabs() : ''}
      <div class="flex-1 overflow-y-auto p-3">
        <div class="mb-4">
          <div class="flex items-center justify-between mb-2">
            <h3 class="font-semibold">Watchtower Report</h3>
            <span class="text-xs text-muted">Last run: ${escapeHtml(lastRunStr)}</span>
          </div>
          <button id="btn-run-watchtower" class="btn btn-primary btn-sm">${loading ? '<span class="spinner"></span> Checking...' : 'Run Check Again'}</button>
        </div>
        
        <div class="grid grid-cols-3 gap-2 mb-4">
          <div class="card p-3 ${leakedItems.length > 0 ? 'border-danger' : ''}">
            <div class="flex items-center gap-2">
              <svg class="icon" style="color: ${leakedItems.length > 0 ? 'var(--ui-danger)' : 'var(--ui-neutral-400)'};" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <circle cx="12" cy="12" r="10"/>
                <line x1="12" y1="8" x2="12" y2="12"/>
                <line x1="12" y1="16" x2="12.01" y2="16"/>
              </svg>
              <span class="font-medium">Leaked</span>
            </div>
            <div class="text-2xl font-bold mt-1 ${leakedItems.length > 0 ? 'text-danger' : ''}">${leakedItems.length}</div>
            <p class="text-xs text-muted mt-1">Found in data breaches</p>
          </div>
          
          <div class="card p-3 ${reusedItems.length > 0 ? 'border-warning' : ''}">
            <div class="flex items-center gap-2">
              <svg class="icon" style="color: ${reusedItems.length > 0 ? 'var(--ui-warning)' : 'var(--ui-neutral-400)'};" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <path d="M10 7V4a2 2 0 0 1 2-2h6a2 2 0 0 1 2 2v3"/>
                <path d="M14 7h4a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2h-4"/>
                <path d="M10 17v3a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-3"/>
                <path d="M10 13H6a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h4"/>
              </svg>
              <span class="font-medium">Reused</span>
            </div>
            <div class="text-2xl font-bold mt-1 ${reusedItems.length > 0 ? 'text-warning' : ''}">${reusedItems.length}</div>
            <p class="text-xs text-muted mt-1">Used on multiple sites</p>
          </div>
          
          <div class="card p-3 ${weakItems.length > 0 ? 'border-warning' : ''}">
            <div class="flex items-center gap-2">
              <svg class="icon" style="color: ${weakItems.length > 0 ? 'var(--ui-warning)' : 'var(--ui-neutral-400)'};" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <path d="M12 22c5.523 0 10-4.477 10-10S17.523 2 12 2 2 6.477 2 12s4.477 10 10 10z"/>
                <path d="M12 6v6l4 2"/>
              </svg>
              <span class="font-medium">Weak</span>
            </div>
            <div class="text-2xl font-bold mt-1 ${weakItems.length > 0 ? 'text-warning' : ''}">${weakItems.length}</div>
            <p class="text-xs text-muted mt-1">Easily guessable</p>
          </div>
        </div>
        
        ${leakedItems.length > 0 ? renderWatchtowerSection('Leaked Passwords', 'These passwords were found in data breaches. Change them immediately.', leakedItems, 'danger') : ''}
        ${reusedItems.length > 0 ? renderWatchtowerSection('Reused Passwords', 'These passwords are used on multiple sites. Use unique passwords for each site.', reusedItems, 'warning') : ''}
        ${weakItems.length > 0 ? renderWatchtowerSection('Weak Passwords', 'These passwords are easily guessable. Use longer, more complex passwords.', weakItems, 'warning') : ''}
        
        ${
          report.items.length > 0 &&
          leakedItems.length === 0 &&
          reusedItems.length === 0 &&
          weakItems.length === 0
            ? `
          <div class="empty-state">
            <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
              <circle cx="12" cy="12" r="10"/>
              <path d="M12 6v6l4 2"/>
            </svg>
            <h3 class="font-medium mt-3">All passwords look good</h3>
            <p class="text-sm text-muted mt-1">No leaked, reused, or weak passwords found</p>
          </div>
        `
            : ''
        }
      </div>
    </div>
  `;
}

function renderWatchtowerSection(
  title: string,
  description: string,
  items: WatchtowerItemResult[],
  severity: 'danger' | 'warning'
): string {
  const severityColor = severity === 'danger' ? 'var(--ui-danger)' : 'var(--ui-warning)';
  const badgeClass = severity === 'danger' ? 'badge-danger' : 'badge-warning';

  return `
    <div class="mb-4">
      <h4 class="font-medium mb-1" style="color: ${severityColor};">${title}</h4>
      <p class="text-sm text-muted mb-3">${description}</p>
      <ul class="list">
        ${items
          .map(
            item => `
          <li class="list-item" data-item-id="${item.itemId}">
            <span class="icon" style="color: ${severityColor};">${
              item.leaked
                ? '<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>'
                : item.reused
                  ? '<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10 7V4a2 2 0 0 1 2-2h6a2 2 0 0 1 2 2v3"/><path d="M14 7h4a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2h-4"/><path d="M10 17v3a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-3"/><path d="M10 13H6a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h4"/></svg>'
                  : '<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22c5.523 0 10-4.477 10-10S17.523 2 12 2 2 6.477 2 12s4.477 10 10 10z"/><path d="M12 6v6l4 2"/></svg>'
            }</span>
            <div class="flex-1 min-w-0 ml-3">
              <div class="flex items-center gap-2">
                <span class="font-medium truncate flex-1">${escapeHtml(item.title)}</span>
                ${item.leaked ? `<span class="badge ${badgeClass}">${item.breachCount} breach${item.breachCount !== 1 ? 'es' : ''}</span>` : ''}
                ${item.reused ? `<span class="badge ${badgeClass}">Reused</span>` : ''}
                ${item.weak ? `<span class="badge ${badgeClass}">Weak</span>` : ''}
              </div>
              <div class="text-sm text-muted truncate">${item.username ? escapeHtml(item.username) : 'No username'}${item.url ? ` • ${escapeHtml(getSafeHttpUrl(item.url)?.origin ?? 'invalid url')}` : ''}</div>
              ${item.weak && item.weakReasons.length > 0 ? `<div class="text-xs text-muted mt-1">${escapeHtml(item.weakReasons.join(', '))}</div>` : ''}
            </div>
            <div class="flex items-center gap-1">
              ${item.url ? `<button class="btn btn-primary btn-sm" data-action="open-site" data-item-id="${item.itemId}" data-url="${escapeHtml(item.url)}">Change password</button>` : ''}
              <button class="btn btn-ghost btn-icon btn-sm" data-action="edit" data-item-id="${item.itemId}" title="Edit in vault">
                <svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg>
              </button>
            </div>
          </li>
        `
          )
          .join('')}
      </ul>
    </div>
  `;
}

function renderToasts(): string {
  if (state.toasts.length === 0) return '';
  return `
    <div id="toast-container" class="fixed bottom-4 left-1/2 -translate-x-1/2 flex flex-col gap-2 z-50 pointer-events-none">
      ${state.toasts
        .map(
          toast => `
        <div class="toast pointer-events-auto" style="background: ${toast.type === 'error' ? 'var(--ui-danger)' : toast.type === 'success' ? 'var(--ui-success)' : 'var(--ui-neutral-900)'};">
          ${escapeHtml(toast.message)}
        </div>
      `
        )
        .join('')}
    </div>
  `;
}

function renderRecoveryModal(): string {
  return `
    <div class="modal-overlay" id="modal-overlay">
      <div class="modal">
        <div class="modal-header">
          <h3 class="modal-title">Recover Vault</h3>
          <button class="modal-close" id="modal-close">&times;</button>
        </div>
        <div class="modal-body">
          <p class="text-sm text-muted mb-4">Enter your recovery key to unlock the vault. The recovery key is a base32 string shown when you created the vault.</p>
          <div class="mb-3">
            <label class="label" for="recovery-key">Recovery Key</label>
            <input type="text" id="recovery-key" class="input" placeholder="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" style="text-transform: uppercase;" autocomplete="off">
          </div>
          <p class="text-xs text-muted">Format: groups of 4 characters, e.g. ABCD-EFGH-IJKL-MNOP</p>
        </div>
        <div class="modal-footer">
          <button type="button" class="btn btn-secondary" id="modal-cancel">Cancel</button>
          <button type="button" class="btn btn-primary" id="btn-recovery-submit">Unlock</button>
        </div>
      </div>
    </div>
  `;
}

function renderLoginModal(): string {
  return `
    <div class="modal-overlay" id="modal-overlay">
      <div class="modal">
        <div class="modal-header">
          <h3 class="modal-title">Sign in to Ruru Server</h3>
          <button class="modal-close" id="modal-close">&times;</button>
        </div>
        <div class="modal-body">
          <div class="mb-3">
            <label class="label" for="server-address">Server Address</label>
            <input type="url" id="server-address" class="input" placeholder="https://ruru.example.com" required>
          </div>
          <div class="divider"></div>
          <button type="button" id="btn-sso-login" class="btn btn-secondary w-full mb-2">
            <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/><path d="M2 12l10 5 10-5"/></svg>
            Continue with SSO
          </button>
          <div class="text-center text-sm text-muted mb-3">or</div>
          <div class="mb-3">
            <label class="label" for="login-email">Email</label>
            <input type="email" id="login-email" class="input" placeholder="user@example.com" required>
          </div>
          <div class="mb-3">
            <label class="label" for="login-password">Password</label>
            <input type="password" id="login-password" class="input" placeholder="••••••••" required>
          </div>
          <div class="mb-3">
            <label class="label" for="login-totp">TOTP Code (if enabled)</label>
            <input type="text" id="login-totp" class="input" placeholder="123456" maxlength="6">
          </div>
        </div>
        <div class="modal-footer">
          <button type="button" class="btn btn-secondary" id="modal-cancel">Cancel</button>
          <button type="button" class="btn btn-primary" id="btn-password-login">Sign In</button>
        </div>
      </div>
    </div>
  `;
}

function showToast(message: string, type: 'success' | 'error' | 'info' | 'warning' = 'info'): void {
  const id = ++toastId;
  state.toasts.push({ id, message, type });
  render();
  setTimeout(() => {
    state.toasts = state.toasts.filter(t => t.id !== id);
    render();
  }, 3000);
}

function filterItems(): void {
  const query = state.searchQuery.toLowerCase().trim();
  if (!query) {
    state.filteredItems = state.items.filter(item => !item.notes?.includes('deleted'));
    return;
  }
  state.filteredItems = state.items.filter(item => {
    if (item.notes?.includes('deleted')) return false;
    return (
      item.title.toLowerCase().includes(query) ||
      (item.username?.toLowerCase().includes(query) ?? false) ||
      (item.url?.toLowerCase().includes(query) ?? false) ||
      (item.notes?.toLowerCase().includes(query) ?? false)
    );
  });
}

async function loadStatus(): Promise<void> {
  try {
    const response = await chrome.runtime.sendMessage({ type: 'GET_STATUS' });
    if (response.success) {
      state.locked = response.locked;
      state.vaultHeaderId = response.vaultHeaderId;
      if (!response.locked) {
        await loadItems();
        await loadVaultHeaders();
        await loadAutoLock();
        await runWatchtower();
      }
    }
  } catch {
    console.error('Failed to load status');
  } finally {
    state.isLoading = false;
    render();
  }
  chrome.runtime.sendMessage({ type: 'UPDATE_ACTIVITY' }).catch(() => {});
}

async function loadItems(): Promise<void> {
  try {
    const response = await chrome.runtime.sendMessage({
      type: 'GET_ITEMS',
      search: '',
      typeFilter: '',
    });
    if (response.success) {
      state.items = response.items;
      filterItems();
    }
  } catch {
    console.error('Failed to load items');
  }
}

async function loadVaultHeaders(): Promise<void> {
  try {
    const response = await chrome.runtime.sendMessage({ type: 'GET_VAULT_HEADERS' });
    if (response.success) {
      state.vaultHeaders = response.headers;
    }
  } catch {
    console.error('Failed to load vault headers');
  }
}

async function loadAutoLock(): Promise<void> {
  try {
    const response = await chrome.runtime.sendMessage({ type: 'GET_AUTO_LOCK' });
    if (response.success) {
      state.autoLockMinutes = response.minutes;
    }
  } catch {
    console.error('Failed to load auto-lock');
  }
}

async function runWatchtower(): Promise<void> {
  if (state.locked || !state.vaultHeaderId) return;

  const settings = await chrome.storage.local.get([
    'ruru_watchtower_online_check',
    'ruru_watchtower_enabled',
  ]);
  const onlineCheckEnabled = settings.ruru_watchtower_online_check ?? false;
  const watchtowerEnabled = settings.ruru_watchtower_enabled ?? false;

  if (!watchtowerEnabled) {
    state.watchtowerReport = {
      items: [],
      leakedCount: 0,
      reusedCount: 0,
      weakCount: 0,
      lastRun: Date.now(),
    };
    showToast('Watchtower is disabled in settings', 'info');
    return;
  }

  state.watchtowerLoading = true;
  render();

  try {
    const response = await chrome.runtime.sendMessage({
      type: 'WATCHTOWER_RUN',
      onlineCheckEnabled,
    });

    if (response.success && response.report) {
      state.watchtowerReport = response.report;
      const { leakedCount, reusedCount, weakCount } = response.report;
      if (leakedCount > 0 || reusedCount > 0 || weakCount > 0) {
        showToast(
          `Watchtower found ${leakedCount} leaked, ${reusedCount} reused, ${weakCount} weak passwords`,
          'warning'
        );
      } else {
        showToast('All passwords look good', 'success');
      }
    } else {
      showToast(response.error || 'Watchtower check failed', 'error');
    }
  } catch (e) {
    showToast(e instanceof Error ? e.message : 'Watchtower check failed', 'error');
  } finally {
    state.watchtowerLoading = false;
  }
}

async function handleUnlock(event: Event): Promise<void> {
  event.preventDefault();
  const form = event.target as HTMLFormElement;
  const passwordInput = form.querySelector('#master-password') as HTMLInputElement;
  const password = passwordInput.value;

  if (!password) {
    showToast('Please enter your master password', 'error');
    return;
  }

  state.isLoading = true;
  state.errorMessage = '';
  render();

  try {
    const response = await chrome.runtime.sendMessage({
      type: 'UNLOCK_VAULT',
      masterPassword: password,
      vaultType: 'personal',
    });

    if (response.success) {
      state.locked = false;
      state.vaultHeaderId = response.vaultHeaderId;
      state.items = response.items;
      filterItems();
      await loadVaultHeaders();
      await loadAutoLock();
      await runWatchtower();
      showToast('Vault unlocked', 'success');
    } else {
      state.errorMessage = response.error || 'Failed to unlock vault';
      showToast(state.errorMessage, 'error');
    }
  } catch (e) {
    state.errorMessage = e instanceof Error ? e.message : 'Unlock failed';
    showToast(state.errorMessage, 'error');
  } finally {
    state.isLoading = false;
    render();
  }
}

async function handleRecoveryUnlock(): Promise<void> {
  const recoveryInput = document.getElementById('recovery-key') as HTMLInputElement;
  const recoveryKey = recoveryInput.value.replace(/\s|-/g, '').toUpperCase();

  if (!recoveryKey) {
    showToast('Please enter your recovery key', 'error');
    return;
  }

  state.isLoading = true;
  render();

  try {
    const response = await chrome.runtime.sendMessage({
      type: 'UNLOCK_WITH_RECOVERY_KEY',
      recoveryKey,
      vaultType: 'personal',
    });

    if (response.success) {
      closeModal();
      state.locked = false;
      state.vaultHeaderId = response.vaultHeaderId;
      state.items = response.items;
      filterItems();
      await loadVaultHeaders();
      await loadAutoLock();
      await runWatchtower();
      showToast('Vault unlocked with recovery key', 'success');
    } else {
      showToast(response.error || 'Recovery unlock failed', 'error');
    }
  } catch (e) {
    showToast(e instanceof Error ? e.message : 'Recovery unlock failed', 'error');
  } finally {
    state.isLoading = false;
    render();
  }
}

async function handleLock(): Promise<void> {
  try {
    await chrome.runtime.sendMessage({ type: 'LOCK_VAULT' });
    state.locked = true;
    state.vaultHeaderId = null;
    state.items = [];
    state.filteredItems = [];
    state.vaultHeaders = [];
    showToast('Vault locked', 'info');
  } catch {
    showToast('Failed to lock vault', 'error');
  }
  render();
}

async function handleAddItem(event: Event): Promise<void> {
  event.preventDefault();
  const form = event.target as HTMLFormElement;
  const formData = new FormData(form);

  const type = formData.get('type') as string;
  const title = formData.get('title') as string;

  if (!title) {
    showToast('Title is required', 'error');
    return;
  }

  const itemData: any = {};
  if (formData.get('username')) itemData.username = formData.get('username');
  if (formData.get('password')) itemData.password = formData.get('password');
  if (formData.get('url')) itemData.url = formData.get('url');
  if (formData.get('totp_secret')) itemData.totp_secret = formData.get('totp_secret');
  if (formData.get('notes')) itemData.notes = formData.get('notes');

  if (type === 'card') {
    itemData.card = {
      number: formData.get('card_number'),
      expiry: formData.get('card_expiry'),
      cvv: formData.get('card_cvv'),
      name: formData.get('card_name'),
    };
  }

  if (type === 'identity') {
    itemData.identity = {
      name: formData.get('identity_name'),
      email: formData.get('identity_email'),
      phone: formData.get('identity_phone'),
      address: formData.get('identity_address'),
    };
  }

  state.isLoading = true;
  render();

  try {
    if (state.editingItem) {
      const response = await chrome.runtime.sendMessage({
        type: 'UPDATE_ITEM',
        vaultHeaderId: state.vaultHeaderId,
        itemId: state.editingItem.id,
        title,
        itemData,
      });
      if (response.success) {
        closeModal();
        await loadItems();
        if (type === 'password' || (state.editingItem && state.editingItem.type === 'password')) {
          await runWatchtower();
        }
        showToast('Item updated', 'success');
      } else {
        showToast(response.error || 'Failed to update item', 'error');
      }
    } else {
      const response = await chrome.runtime.sendMessage({
        type: 'ADD_ITEM',
        vaultHeaderId: state.vaultHeaderId,
        itemType: type,
        title,
        itemData,
      });
      if (response.success) {
        closeModal();
        await loadItems();
        if (type === 'password') {
          await runWatchtower();
        }
        showToast('Item added', 'success');
      } else {
        showToast(response.error || 'Failed to add item', 'error');
      }
    }
  } catch (e) {
    showToast(e instanceof Error ? e.message : 'Operation failed', 'error');
  } finally {
    state.isLoading = false;
    state.editingItem = null;
    render();
  }
}

async function handleDeleteItem(itemId: string): Promise<void> {
  const deletedItem = state.items.find(i => i.id === itemId);
  const wasPassword = deletedItem?.type === 'password';

  if (!confirm('Delete this item? This action cannot be undone.')) return;

  try {
    const response = await chrome.runtime.sendMessage({
      type: 'DELETE_ITEM',
      vaultHeaderId: state.vaultHeaderId,
      itemId,
    });
    if (response.success) {
      await loadItems();
      if (wasPassword) {
        await runWatchtower();
      }
      showToast('Item deleted', 'success');
    } else {
      showToast(response.error || 'Failed to delete item', 'error');
    }
  } catch (e) {
    showToast(e instanceof Error ? e.message : 'Delete failed', 'error');
  }
}

async function handleCopyPassword(itemId: string): Promise<void> {
  const item = state.items.find(i => i.id === itemId);
  if (!item?.password) return;

  await navigator.clipboard.writeText(item.password);
  showToast('Password copied', 'success');

  setTimeout(async () => {
    try {
      await navigator.clipboard.readText();
      await navigator.clipboard.writeText('');
    } catch {
      // Ignore clipboard errors
    }
  }, 30000);
}

async function handleCopyUsername(itemId: string): Promise<void> {
  const item = state.items.find(i => i.id === itemId);
  if (!item?.username) return;

  await navigator.clipboard.writeText(item.username);
  showToast('Username copied', 'success');
}

async function handleCopyTOTP(itemId: string): Promise<void> {
  const item = state.items.find(i => i.id === itemId);
  if (!item?.totp_secret) return;

  try {
    const response = await chrome.runtime.sendMessage({
      type: 'GET_TOTP',
      secret: item.totp_secret,
    });
    if (response.success && response.code) {
      await navigator.clipboard.writeText(response.code);
      showToast('TOTP code copied', 'success');
    } else {
      showToast('Failed to generate TOTP', 'error');
    }
  } catch {
    showToast('Failed to generate TOTP', 'error');
  }
}

async function handleGeneratePassword(): Promise<void> {
  try {
    const response = await chrome.runtime.sendMessage({
      type: 'GENERATE_PASSWORD',
      options: { length: 16, uppercase: true, lowercase: true, numbers: true, symbols: true },
    });
    if (response.success && response.password) {
      const passwordInput = document.getElementById('item-password') as HTMLInputElement;
      if (passwordInput) {
        passwordInput.value = response.password;
        passwordInput.dispatchEvent(new Event('input', { bubbles: true }));
      }
      showToast('Generated secure password', 'success');
    }
  } catch {
    showToast('Failed to generate password', 'error');
  }
}

function openAddItemModal(editingItem?: VaultItem): void {
  state.editingItem = editingItem || null;
  state.showAddItem = true;
  render();

  setTimeout(() => {
    const typeSelect = document.getElementById('item-type') as HTMLSelectElement;
    if (typeSelect) {
      typeSelect.addEventListener('change', updateFormFields);
      updateFormFields();
    }
  }, 0);
}

function updateFormFields(): void {
  const typeSelect = document.getElementById('item-type') as HTMLSelectElement;
  if (!typeSelect) return;

  const type = typeSelect.value;
  const fields = {
    username: document.getElementById('fields-username')!,
    password: document.getElementById('fields-password')!,
    url: document.getElementById('fields-url')!,
    totp: document.getElementById('fields-totp')!,
    notes: document.getElementById('fields-notes')!,
    card: document.getElementById('fields-card')!,
    identity: document.getElementById('fields-identity')!,
  };

  Object.values(fields).forEach(f => f.classList.add('hidden'));

  fields.username.classList.remove('hidden');
  fields.notes.classList.remove('hidden');

  switch (type) {
    case 'password':
      fields.password.classList.remove('hidden');
      fields.url.classList.remove('hidden');
      break;
    case 'note':
      // Only username, notes fields shown
      break;
    case 'card':
      fields.card.classList.remove('hidden');
      break;
    case 'identity':
      fields.identity.classList.remove('hidden');
      break;
    case 'totp':
      fields.totp.classList.remove('hidden');
      fields.username.classList.remove('hidden');
      break;
  }
}

function closeModal(): void {
  state.showAddItem = false;
  state.editingItem = null;
  render();
}

function attachEventListeners(): void {
  const unlockForm = document.getElementById('unlock-form');
  if (unlockForm) unlockForm.addEventListener('submit', handleUnlock);

  const lockBtn = document.getElementById('btn-lock');
  if (lockBtn) lockBtn.addEventListener('click', handleLock);

  const settingsBtn = document.getElementById('btn-settings');
  if (settingsBtn) settingsBtn.addEventListener('click', () => chrome.runtime.openOptionsPage());

  const recoveryBtn = document.getElementById('btn-recovery');
  if (recoveryBtn) {
    recoveryBtn.addEventListener('click', () => {
      // nosemgrep: ruru-ts-unsafe-dom - static modal template from renderRecoveryModal()
      app.innerHTML += renderRecoveryModal();
      attachModalListeners();
    });
  }

  const loginBtn = document.getElementById('btn-login');
  if (loginBtn) {
    loginBtn.addEventListener('click', () => {
      // nosemgrep: ruru-ts-unsafe-dom - static modal template from renderLoginModal()
      app.innerHTML += renderLoginModal();
      attachLoginModalListeners();
    });
  }

  const addItemBtn = document.getElementById('btn-add-item');
  if (addItemBtn) addItemBtn.addEventListener('click', () => openAddItemModal());

  const addFirstBtn = document.getElementById('btn-add-first');
  if (addFirstBtn) addFirstBtn.addEventListener('click', () => openAddItemModal());

  const searchInput = document.getElementById('search-input');
  if (searchInput) {
    searchInput.addEventListener('input', e => {
      state.searchQuery = (e.target as HTMLInputElement).value;
      filterItems();
      render();
    });
  }

  document.querySelectorAll('[data-tab]').forEach(tab => {
    tab.addEventListener('click', async e => {
      state.activeTab = (e.currentTarget as HTMLElement).dataset.tab as
        'personal' | 'shared' | 'watchtower';
      if (state.activeTab === 'watchtower') {
        await runWatchtower();
      } else {
        await loadItems();
      }
      render();
    });
  });

  document.querySelectorAll('[data-item-id]').forEach(el => {
    const itemId = el.getAttribute('data-item-id')!;
    const action = el.getAttribute('data-action');

    if (action === 'copy-password') {
      el.addEventListener('click', () => handleCopyPassword(itemId));
    } else if (action === 'copy-username') {
      el.addEventListener('click', () => handleCopyUsername(itemId));
    } else if (action === 'totp') {
      el.addEventListener('click', () => handleCopyTOTP(itemId));
    } else if (action === 'edit') {
      el.addEventListener('click', () => {
        const item = state.items.find(i => i.id === itemId);
        if (item) openAddItemModal(item);
      });
    } else if (action === 'delete') {
      el.addEventListener('click', () => handleDeleteItem(itemId));
    } else if (action === 'open-site') {
      const url = el.getAttribute('data-url');
      if (url) {
        const safeUrl = getSafeHttpUrl(url);
        if (safeUrl) {
          el.addEventListener('click', () => {
            chrome.tabs.create({ url: safeUrl.toString() });
          });
        }
      }
    }
  });

  const runWatchtowerBtn = document.getElementById('btn-run-watchtower');
  if (runWatchtowerBtn) {
    runWatchtowerBtn.addEventListener('click', async () => {
      await runWatchtower();
      render();
    });
  }

  const itemForm = document.getElementById('item-form');
  if (itemForm) itemForm.addEventListener('submit', handleAddItem);

  const generatePasswordBtn = document.getElementById('btn-generate-password');
  if (generatePasswordBtn) generatePasswordBtn.addEventListener('click', handleGeneratePassword);

  const modalClose = document.getElementById('modal-close');
  if (modalClose) modalClose.addEventListener('click', closeModal);

  const modalCancel = document.getElementById('modal-cancel');
  if (modalCancel) modalCancel.addEventListener('click', closeModal);

  const modalOverlay = document.getElementById('modal-overlay');
  if (modalOverlay) {
    modalOverlay.addEventListener('click', e => {
      if (e.target === modalOverlay) closeModal();
    });
  }
}

function attachModalListeners(): void {
  const recoverySubmit = document.getElementById('btn-recovery-submit');
  if (recoverySubmit) recoverySubmit.addEventListener('click', handleRecoveryUnlock);

  const recoveryInput = document.getElementById('recovery-key');
  if (recoveryInput) {
    recoveryInput.addEventListener('keydown', e => {
      if (e.key === 'Enter') handleRecoveryUnlock();
    });
  }

  const modalClose = document.getElementById('modal-close');
  if (modalClose) modalClose.addEventListener('click', closeModal);

  const modalCancel = document.getElementById('modal-cancel');
  if (modalCancel) modalCancel.addEventListener('click', closeModal);

  const modalOverlay = document.getElementById('modal-overlay');
  if (modalOverlay) {
    modalOverlay.addEventListener('click', e => {
      if (e.target === modalOverlay) closeModal();
    });
  }
}

function attachLoginModalListeners(): void {
  const ssoLoginBtn = document.getElementById('btn-sso-login');
  if (ssoLoginBtn) {
    ssoLoginBtn.addEventListener('click', async () => {
      const serverAddressInput = document.getElementById('server-address') as HTMLInputElement;
      const serverAddress = serverAddressInput.value;
      if (!serverAddress) {
        showToast('Please enter server address', 'error');
        return;
      }

      try {
        const response = await chrome.runtime.sendMessage({
          type: 'BEGIN_SSO_LOGIN',
          serverAddress,
        });
        if (response.success) {
          showToast('Complete sign-in in the new window', 'info');
          chrome.identity.launchWebAuthFlow(
            {
              url: `${serverAddress}/auth/sso?challenge=${response.challenge}`,
              interactive: true,
            },
            async redirectUrl => {
              if (chrome.runtime.lastError || !redirectUrl) {
                showToast('SSO sign-in cancelled', 'error');
                return;
              }
              const url = new URL(redirectUrl);
              const payload = {
                challenge_id: url.searchParams.get('challenge_id'),
                credential_id: url.searchParams.get('credential_id'),
                client_data_json: url.searchParams.get('client_data_json'),
                attestation_object: url.searchParams.get('attestation_object'),
              };
              const completeResponse = await chrome.runtime.sendMessage({
                type: 'COMPLETE_SSO_LOGIN',
                serverAddress,
                payload,
              });
              if (completeResponse.success) {
                closeModal();
                state.locked = false;
                state.vaultHeaders = completeResponse.vaultHeaders;
                await loadItems();
                await loadAutoLock();
                showToast('Signed in successfully', 'success');
                render();
              } else {
                showToast(completeResponse.error || 'SSO completion failed', 'error');
              }
            }
          );
        } else {
          showToast(response.error || 'Failed to start SSO', 'error');
        }
      } catch (e) {
        showToast(e instanceof Error ? e.message : 'SSO failed', 'error');
      }
    });
  }

  const passwordLoginBtn = document.getElementById('btn-password-login');
  if (passwordLoginBtn) {
    passwordLoginBtn.addEventListener('click', async () => {
      const serverAddressInput = document.getElementById('server-address') as HTMLInputElement;
      const emailInput = document.getElementById('login-email') as HTMLInputElement;
      const passwordInput = document.getElementById('login-password') as HTMLInputElement;
      const totpInput = document.getElementById('login-totp') as HTMLInputElement;

      const serverAddress = serverAddressInput.value;
      const email = emailInput.value;
      const password = passwordInput.value;
      const totpCode = totpInput.value || undefined;

      if (!serverAddress || !email || !password) {
        showToast('Please fill all required fields', 'error');
        return;
      }

      try {
        const response = await chrome.runtime.sendMessage({
          type: 'LOGIN_PASSWORD',
          serverAddress,
          email,
          password,
          totpCode,
        });

        if (response.success) {
          closeModal();
          state.locked = false;
          state.vaultHeaders = response.vaultHeaders;
          await loadItems();
          await loadAutoLock();
          showToast('Signed in successfully', 'success');
          render();
        } else {
          showToast(response.error || 'Login failed', 'error');
        }
      } catch (e) {
        showToast(e instanceof Error ? e.message : 'Login failed', 'error');
      }
    });
  }

  const modalClose = document.getElementById('modal-close');
  if (modalClose) modalClose.addEventListener('click', closeModal);

  const modalCancel = document.getElementById('modal-cancel');
  if (modalCancel) modalCancel.addEventListener('click', closeModal);

  const modalOverlay = document.getElementById('modal-overlay');
  if (modalOverlay) {
    modalOverlay.addEventListener('click', e => {
      if (e.target === modalOverlay) closeModal();
    });
  }
}

document.addEventListener('DOMContentLoaded', () => {
  loadStatus();

  chrome.runtime.onMessage.addListener(message => {
    if (message.type === 'VAULT_LOCKED') {
      state.locked = true;
      state.items = [];
      state.filteredItems = [];
      render();
    }
  });
});
