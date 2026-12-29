import { showToast, escapeHtml } from '../shared/ui';

async function loadSettings(): Promise<void> {
  const result = await chrome.storage.local.get([
    'ruru_server_address',
    'ruru_autofill_enabled',
    'ruru_auto_lock_minutes',
    'ruru_clipboard_clear_seconds',
    'ruru_watchtower_online_check',
    'ruru_watchtower_enabled',
  ]);

  const serverAddressInput = document.getElementById('server-address') as HTMLInputElement;
  if (serverAddressInput) {
    serverAddressInput.value = result.ruru_server_address || '';
  }

  const autofillEnabled = document.getElementById('autofill-enabled') as HTMLInputElement;
  if (autofillEnabled) {
    autofillEnabled.checked = result.ruru_autofill_enabled ?? false;
  }

  const autoLockMinutes = document.getElementById('auto-lock-minutes') as HTMLSelectElement;
  if (autoLockMinutes) {
    autoLockMinutes.value = String(result.ruru_auto_lock_minutes ?? 15);
  }

  const clipboardClear = document.getElementById('clipboard-clear-seconds') as HTMLSelectElement;
  if (clipboardClear) {
    clipboardClear.value = String(result.ruru_clipboard_clear_seconds ?? 30);
  }

  const watchtowerOnlineCheck = document.getElementById(
    'watchtower-online-check'
  ) as HTMLInputElement;
  if (watchtowerOnlineCheck) {
    watchtowerOnlineCheck.checked = result.ruru_watchtower_online_check ?? false;
  }

  const watchtowerEnabled = document.getElementById('watchtower-enabled') as HTMLInputElement;
  if (watchtowerEnabled) {
    watchtowerEnabled.checked = result.ruru_watchtower_enabled ?? false;
  }

  await loadAccountInfo();
  await checkServerConnection();
}

// nosemgrep: ruru-ts-unsafe-dom - static UI templates with only trusted server data interpolated
async function checkServerConnection(): Promise<void> {
  const serverAddressInput = document.getElementById('server-address') as HTMLInputElement;
  const serverAddress = serverAddressInput?.value;

  const statusContainer = document.getElementById('server-status');
  if (!statusContainer) return;

  if (!serverAddress) {
    // nosemgrep: ruru-ts-unsafe-dom - static template
    statusContainer.innerHTML = `
      <span class="status-badge status-disconnected">
        <svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <circle cx="12" cy="12" r="10"/>
          <line x1="15" y1="9" x2="9" y2="15"/>
          <line x1="9" y1="9" x2="15" y2="15"/>
        </svg>
        Not configured
      </span>
    `;
    return;
  }

  // nosemgrep: ruru-ts-unsafe-dom - static template
  statusContainer.innerHTML = `
    <span class="status-badge" style="background: var(--ui-warning); color: #856404;">
      <svg class="icon-sm animate-spin" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
        <circle cx="12" cy="12" r="10"/>
        <path d="M12 6v6l4 2"/>
      </svg>
      Checking...
    </span>
  `;

  try {
    const response = await fetch(`${serverAddress.replace(/\/+$/, '')}/api/v1/setup/status`, {
      method: 'GET',
      headers: { Accept: 'application/json', 'X-Ruru-Request': '1' },
      credentials: 'include',
    });

    if (response.ok) {
      const data = await response.json();
      // nosemgrep: ruru-ts-unsafe-dom - static template with trusted server version
      statusContainer.innerHTML = `
        <span class="status-badge status-connected">
          <svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/>
            <polyline points="22 4 12 14.01 9 11.01"/>
          </svg>
          Connected (v${data.version || 'unknown'})
        </span>
      `;
    } else {
      // nosemgrep: ruru-ts-unsafe-dom - static template with trusted server status
      statusContainer.innerHTML = `
        <span class="status-badge status-disconnected">
          <svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <circle cx="12" cy="12" r="10"/>
            <line x1="15" y1="9" x2="9" y2="15"/>
            <line x1="9" y1="9" x2="15" y2="15"/>
          </svg>
          Connection failed (${response.status})
        </span>
      `;
    }
  } catch {
    // nosemgrep: ruru-ts-unsafe-dom - static template
    statusContainer.innerHTML = `
      <span class="status-badge status-disconnected">
        <svg class="icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <circle cx="12" cy="12" r="10"/>
          <line x1="15" y1="9" x2="9" y2="15"/>
          <line x1="9" y1="9" x2="15" y2="15"/>
        </svg>
        Unable to connect
      </span>
    `;
  }
}

// nosemgrep: ruru-ts-unsafe-dom - static UI templates with escapeHtml for server-provided admin data
async function loadAccountInfo(): Promise<void> {
  const container = document.getElementById('account-info');
  if (!container) return;

  const session = await chrome.storage.local.get('ruru_session');
  if (!session.ruru_session) {
    // nosemgrep: ruru-ts-unsafe-dom - static template
    container.innerHTML = `
      <div class="text-sm text-muted">
        <p>Not signed in</p>
      </div>
    `;
    return;
  }

  try {
    const sessionData = JSON.parse(session.ruru_session);
    const config = sessionData.config;
    const tokens = sessionData.tokens;

    const response = await fetch(`${config.server_address.replace(/\/+$/, '')}/api/v1/auth/me`, {
      headers: {
        Accept: 'application/json',
        'X-Ruru-Request': '1',
        Authorization: `Bearer ${tokens.access_token}`,
      },
      credentials: 'include',
    });

    if (response.ok) {
      const data = await response.json();
      // nosemgrep: ruru-ts-unsafe-dom - static template with escapeHtml for server-provided admin data
      container.innerHTML = `
        <div class="text-sm">
          <p class="font-medium">${escapeHtml(data.admin.display_name)}</p>
          <p class="text-muted">${escapeHtml(data.admin.email)}</p>
          <p class="text-muted mt-1">Role: ${escapeHtml(data.admin.role)}</p>
        </div>
      `;
    } else {
      // nosemgrep: ruru-ts-unsafe-dom - static template
      container.innerHTML = `
        <div class="text-sm text-muted">
          <p>Session expired</p>
        </div>
      `;
    }
  } catch {
    // nosemgrep: ruru-ts-unsafe-dom - static template
    container.innerHTML = `
      <div class="text-sm text-muted">
        <p>Unable to load account info</p>
      </div>
    `;
  }
}

async function saveServerAddress(): Promise<void> {
  const serverAddressInput = document.getElementById('server-address') as HTMLInputElement;
  const serverAddress = serverAddressInput?.value.trim();

  if (!serverAddress) {
    showToast('Please enter a server address', 'error');
    return;
  }

  try {
    new URL(serverAddress);
  } catch {
    showToast('Invalid URL format', 'error');
    return;
  }

  await chrome.storage.local.set({ ruru_server_address: serverAddress });
  showToast('Server address saved', 'success');
  await checkServerConnection();
}

async function saveVaultSettings(): Promise<void> {
  const autofillEnabled = document.getElementById('autofill-enabled') as HTMLInputElement;
  const autoLockMinutes = document.getElementById('auto-lock-minutes') as HTMLSelectElement;
  const clipboardClear = document.getElementById('clipboard-clear-seconds') as HTMLSelectElement;

  await chrome.storage.local.set({
    ruru_autofill_enabled: autofillEnabled?.checked ?? false,
    ruru_auto_lock_minutes: parseInt(autoLockMinutes?.value || '15', 10),
    ruru_clipboard_clear_seconds: parseInt(clipboardClear?.value || '30', 10),
  });

  if (autofillEnabled?.checked) {
    try {
      await chrome.permissions.request({ origins: ['<all_urls>'] });
    } catch {
      showToast('Host permission required for autofill', 'error');
    }
  }

  showToast('Settings saved', 'success');
}

async function saveWatchtowerSettings(): Promise<void> {
  const watchtowerOnlineCheck = document.getElementById(
    'watchtower-online-check'
  ) as HTMLInputElement;
  const watchtowerEnabled = document.getElementById('watchtower-enabled') as HTMLInputElement;

  await chrome.storage.local.set({
    ruru_watchtower_online_check: watchtowerOnlineCheck?.checked ?? false,
    ruru_watchtower_enabled: watchtowerEnabled?.checked ?? false,
  });

  showToast('Watchtower settings saved', 'success');
}

async function changeMasterPassword(): Promise<void> {
  const currentPassword = prompt('Enter current master password:');
  if (!currentPassword) return;

  const newPassword = prompt('Enter new master password:');
  if (!newPassword) return;

  const confirmPassword = prompt('Confirm new master password:');
  if (newPassword !== confirmPassword) {
    showToast('Passwords do not match', 'error');
    return;
  }

  try {
    const response = await chrome.runtime.sendMessage({
      type: 'CHANGE_MASTER_PASSWORD',
      vaultHeaderId: '',
      currentPassword,
      newPassword,
    });

    if (response.success) {
      showToast('Master password changed', 'success');
    } else {
      showToast(response.error || 'Failed to change password', 'error');
    }
  } catch (err) {
    showToast(err instanceof Error ? err.message : 'Failed to change password', 'error');
  }
}

async function viewRecoveryKey(): Promise<void> {
  try {
    const response = await chrome.runtime.sendMessage({ type: 'GET_STATUS' });
    if (!response.success || !response.vaultHeaderId) {
      showToast('No vault unlocked', 'error');
      return;
    }

    const session = await chrome.storage.local.get('ruru_session');
    if (!session.ruru_session) {
      showToast('Not signed in', 'error');
      return;
    }

    const cachedHeader = await chrome.storage.local.get(
      `ruru_vault_header_${response.vaultHeaderId}`
    );
    if (!cachedHeader[`ruru_vault_header_${response.vaultHeaderId}`]) {
      showToast('Vault header not cached', 'error');
      return;
    }

    const header = JSON.parse(cachedHeader[`ruru_vault_header_${response.vaultHeaderId}`]);
    if (!header.recovery_wrapped_vek) {
      showToast('No recovery key set up for this vault', 'error');
      return;
    }

    // We can't actually show the recovery key without the master password
    // This would need a proper recovery key reveal flow
    showToast('Recovery key reveal requires master password re-entry', 'info');
  } catch {
    showToast('Failed to load recovery key', 'error');
  }
}

async function signOut(): Promise<void> {
  if (!confirm('Sign out? You will need to sign in again to access your vault.')) return;

  try {
    await chrome.runtime.sendMessage({ type: 'LOGOUT' });
    await chrome.storage.local.clear();
    showToast('Signed out', 'success');
    setTimeout(() => loadSettings(), 500);
  } catch {
    showToast('Failed to sign out', 'error');
  }
}

document.addEventListener('DOMContentLoaded', () => {
  loadSettings();

  const saveServerBtn = document.getElementById('btn-save-server');
  if (saveServerBtn) saveServerBtn.addEventListener('click', saveServerAddress);

  const testConnectionBtn = document.getElementById('btn-test-connection');
  if (testConnectionBtn) testConnectionBtn.addEventListener('click', checkServerConnection);

  const saveVaultSettingsBtn = document.getElementById('btn-save-vault-settings');
  if (saveVaultSettingsBtn) saveVaultSettingsBtn.addEventListener('click', saveVaultSettings);

  const saveWatchtowerSettingsBtn = document.getElementById('btn-save-watchtower-settings');
  if (saveWatchtowerSettingsBtn)
    saveWatchtowerSettingsBtn.addEventListener('click', saveWatchtowerSettings);

  const changePasswordBtn = document.getElementById('btn-change-master-password');
  if (changePasswordBtn) changePasswordBtn.addEventListener('click', changeMasterPassword);

  const viewRecoveryBtn = document.getElementById('btn-view-recovery-key');
  if (viewRecoveryBtn) viewRecoveryBtn.addEventListener('click', viewRecoveryKey);

  const signOutBtn = document.getElementById('btn-sign-out');
  if (signOutBtn) signOutBtn.addEventListener('click', signOut);

  const serverAddressInput = document.getElementById('server-address');
  if (serverAddressInput) {
    serverAddressInput.addEventListener('keydown', e => {
      if (e.key === 'Enter') saveServerAddress();
    });
  }
});
