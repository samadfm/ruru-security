import { escapeHtml } from '../shared/ui';

function querySelector<T extends Element>(parent: Element | Document, selector: string): T | null {
  const result = parent.querySelector(selector);
  return (result as T) ?? null;
}

function querySelectorAll<T extends Element>(
  parent: Element | Document,
  selector: string
): NodeListOf<T> {
  return parent.querySelectorAll(selector) as NodeListOf<T>;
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
}

interface LoginForm {
  form: HTMLFormElement;
  usernameField: HTMLInputElement | null | undefined;
  passwordField: HTMLInputElement | null | undefined;
  submitButton: HTMLButtonElement | HTMLInputElement | null | undefined;
}

interface CredentialMatch {
  item: VaultItem;
  usernameField: HTMLInputElement;
  passwordField: HTMLInputElement;
}

const observedForms = new WeakSet<HTMLFormElement>();
const savePromptShown = new WeakSet<HTMLFormElement>();
const matchedCredentials = new Map<HTMLFormElement, CredentialMatch>();

function getPageOrigin(): string {
  return window.location.origin;
}

export function isTopFrame(): boolean {
  return window.self === window.top;
}

export function isLocalhostOrigin(origin: string): boolean {
  try {
    const url = new URL(origin);
    return url.hostname === 'localhost' || url.hostname === '127.0.0.1';
  } catch {
    return false;
  }
}

export function originsMatchExactly(itemOrigin: string, pageOrigin: string): boolean {
  if (itemOrigin !== pageOrigin) return false;
  try {
    const itemUrl = new URL(itemOrigin);
    const pageUrl = new URL(pageOrigin);
    if (itemUrl.protocol !== pageUrl.protocol) return false;
    if (itemUrl.host !== pageUrl.host) return false;
    if (itemUrl.protocol === 'https:' && pageUrl.protocol === 'http:') return false;
    if (pageUrl.protocol === 'http:' && !isLocalhostOrigin(pageOrigin)) return false;
  } catch {
    return false;
  }
  return true;
}

export function isElementVisible(element: HTMLElement): boolean {
  const style = window.getComputedStyle(element);
  if (style.display === 'none') return false;
  if (style.visibility === 'hidden') return false;
  if (style.opacity === '0') return false;
  if (element.offsetWidth === 0 && element.offsetHeight === 0) return false;
  const rect = element.getBoundingClientRect();
  if (rect.width === 0 || rect.height === 0) return false;
  const viewportWidth = window.innerWidth || document.documentElement.clientWidth;
  const viewportHeight = window.innerHeight || document.documentElement.clientHeight;
  if (rect.right <= 0 || rect.bottom <= 0) return false;
  if (rect.left >= viewportWidth || rect.top >= viewportHeight) return false;
  return true;
}

function findLoginForms(): LoginForm[] {
  const forms: LoginForm[] = [];
  const formElements = querySelectorAll<HTMLFormElement>(document, 'form');

  for (const form of formElements) {
    if (observedForms.has(form)) continue;
    if (!isElementVisible(form)) continue;

    const passwordFields = querySelectorAll<HTMLInputElement>(form, 'input[type="password"]');
    if (passwordFields.length === 0) continue;

    let usernameField: HTMLInputElement | null = null;
    const usernameSelectors = [
      'input[type="email"]',
      'input[type="text"][autocomplete="username"]',
      'input[type="text"][autocomplete="email"]',
      'input[name*="user" i]',
      'input[name*="email" i]',
      'input[name*="login" i]',
      'input[id*="user" i]',
      'input[id*="email" i]',
      'input[id*="login" i]',
    ];

    for (const selector of usernameSelectors) {
      const field = querySelector<HTMLInputElement>(form, selector);
      if (field && isElementVisible(field) && field !== passwordFields[0]) {
        usernameField = field;
        break;
      }
    }

    if (!usernameField) {
      const textFields = querySelectorAll<HTMLInputElement>(
        form,
        'input[type="text"], input[type="email"]'
      );
      for (const field of textFields) {
        if (isElementVisible(field) && field !== passwordFields[0]) {
          usernameField = field;
          break;
        }
      }
    }

    let submitButton: HTMLButtonElement | HTMLInputElement | null = null;
    const submitSelectors = ['button[type="submit"]', 'input[type="submit"]', 'button:not([type])'];
    for (const selector of submitSelectors) {
      const btn = querySelector<HTMLButtonElement | HTMLInputElement>(form, selector);
      if (btn && isElementVisible(btn)) {
        submitButton = btn;
        break;
      }
    }

    forms.push({ form, usernameField, passwordField: passwordFields[0], submitButton });
    observedForms.add(form);
  }

  return forms;
}

function findSignupForms(): LoginForm[] {
  const forms: LoginForm[] = [];
  const formElements = querySelectorAll<HTMLFormElement>(document, 'form');

  for (const form of formElements) {
    if (observedForms.has(form)) continue;
    if (!isElementVisible(form)) continue;

    const passwordFields = querySelectorAll<HTMLInputElement>(form, 'input[type="password"]');
    if (passwordFields.length < 1) continue;

    const hasConfirm = Array.from(passwordFields).some(
      f =>
        f.name.toLowerCase().includes('confirm') ||
        f.id.toLowerCase().includes('confirm') ||
        f.autocomplete === 'new-password'
    );

    if (!hasConfirm) continue;

    let usernameField: HTMLInputElement | null = null;
    const usernameSelectors = [
      'input[type="email"]',
      'input[type="text"][autocomplete="username"]',
      'input[type="text"][autocomplete="email"]',
      'input[name*="user" i]',
      'input[name*="email" i]',
    ];

    for (const selector of usernameSelectors) {
      const field = querySelector<HTMLInputElement>(form, selector);
      if (field && isElementVisible(field)) {
        usernameField = field;
        break;
      }
    }

    let submitButton: HTMLButtonElement | HTMLInputElement | null = null;
    const submitSelectors = ['button[type="submit"]', 'input[type="submit"]', 'button:not([type])'];
    for (const selector of submitSelectors) {
      const btn = querySelector<HTMLButtonElement | HTMLInputElement>(form, selector);
      if (btn && isElementVisible(btn)) {
        submitButton = btn;
        break;
      }
    }

    forms.push({ form, usernameField, passwordField: passwordFields[0], submitButton });
    observedForms.add(form);
  }

  return forms;
}

export async function getMatchingCredentials(origin: string): Promise<VaultItem[]> {
  return new Promise(resolve => {
    chrome.runtime.sendMessage({ type: 'GET_CREDENTIALS_FOR_ORIGIN', origin }, response => {
      if (!response?.success || !response.items) {
        resolve([]);
        return;
      }

      const matches = response.items.filter((item: VaultItem) => {
        if (!item.url) return false;
        try {
          const itemUrl = new URL(item.url);
          return originsMatchExactly(itemUrl.origin, origin);
        } catch {
          return false;
        }
      });
      resolve(matches);
    });
  });
}

function fillCredentials(match: CredentialMatch): void {
  const { usernameField, passwordField, item } = match;

  if (usernameField && item.username && isElementVisible(usernameField)) {
    usernameField.focus();
    usernameField.value = item.username;
    usernameField.dispatchEvent(new Event('input', { bubbles: true }));
    usernameField.dispatchEvent(new Event('change', { bubbles: true }));
  }

  if (passwordField && item.password && isElementVisible(passwordField)) {
    passwordField.focus();
    passwordField.value = item.password;
    passwordField.dispatchEvent(new Event('input', { bubbles: true }));
    passwordField.dispatchEvent(new Event('change', { bubbles: true }));
  }
}

export function showSavePrompt(
  form: HTMLFormElement,
  usernameField: HTMLInputElement,
  passwordField: HTMLInputElement,
  isUpdate = false
): void {
  if (savePromptShown.has(form)) return;
  savePromptShown.add(form);

  const host = document.createElement('div');
  const shadow = host.attachShadow({ mode: 'closed' });
  host.style.cssText = `
    position: fixed;
    bottom: 20px;
    right: 20px;
    z-index: 2147483647;
  `;

  const prompt = document.createElement('div');
  prompt.className = 'ruru-save-prompt';
  prompt.style.cssText = `
    position: relative;
    background: white;
    border: 1px solid #ddd;
    border-radius: 8px;
    box-shadow: 0 4px 12px rgba(0,0,0,0.15);
    padding: 16px;
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    font-size: 14px;
    max-width: 320px;
    animation: slideIn 0.2s ease-out;
  `;

  const style = document.createElement('style');
  style.textContent = `
    @keyframes slideIn { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: translateY(0); } }
    .ruru-save-prompt button { padding: 8px 16px; border-radius: 4px; border: none; cursor: pointer; font-size: 13px; margin-right: 8px; }
    .ruru-save-prompt .primary { background: #0066cc; color: white; }
    .ruru-save-prompt .secondary { background: #f0f0f0; color: #333; }
    .ruru-save-prompt .dismiss { background: transparent; color: #666; float: right; padding: 0; margin: 0; font-size: 18px; line-height: 1; }
  `;
  shadow.appendChild(style);

  const origin = getPageOrigin();
  // nosemgrep: ruru-ts-unsafe-dom - static template with escapeHtml for user-controlled origin
  prompt.innerHTML = `
    <button class="dismiss" title="Dismiss">&times;</button>
    <strong>Ruru Password Vault</strong>
    <p style="margin: 8px 0;">${isUpdate ? 'Update' : 'Save'} password for <strong>${escapeHtml(origin)}</strong>?</p>
    <div>
      <button class="primary" data-action="save">${isUpdate ? 'Update' : 'Save'}</button>
      <button class="secondary" data-action="never">Never for this site</button>
      <button class="secondary" data-action="dismiss">${isUpdate ? 'Not now' : 'Cancel'}</button>
    </div>
  `;

  shadow.appendChild(prompt);
  document.body.appendChild(host);

  shadow.querySelectorAll<HTMLButtonElement>('button[data-action]').forEach(btn => {
    btn.addEventListener('click', async e => {
      const action = (e.target as HTMLButtonElement).dataset.action;
      host.remove();

      if (action === 'save') {
        await saveCredential(form, usernameField, passwordField, isUpdate);
      } else if (action === 'never') {
        await addToNeverList(origin);
      }
    });
  });

  setTimeout(() => {
    if (host.parentNode) host.remove();
  }, 30000);
}

async function saveCredential(
  form: HTMLFormElement,
  usernameField: HTMLInputElement,
  passwordField: HTMLInputElement,
  isUpdate: boolean
): Promise<void> {
  const username = usernameField.value;
  const password = passwordField.value;
  const url = window.location.href;

  if (!username || !password) return;

  return new Promise(resolve => {
    chrome.runtime.sendMessage(
      { type: 'SAVE_CREDENTIAL_FOR_ORIGIN', username, password, url },
      response => {
        if (response?.success) {
          showNotification(isUpdate ? 'Password updated' : 'Password saved');
        } else {
          showNotification('Failed to save: ' + (response?.error || 'Unknown error'));
        }
        resolve();
      }
    );
  });
}

async function addToNeverList(origin: string): Promise<void> {
  const result = await chrome.storage.local.get('ruru_never_save');
  const neverList: string[] = result.ruru_never_save || [];
  if (!neverList.includes(origin)) {
    neverList.push(origin);
    await chrome.storage.local.set({ ruru_never_save: neverList });
  }
}

async function isNeverListed(origin: string): Promise<boolean> {
  const result = await chrome.storage.local.get('ruru_never_save');
  const neverList: string[] = result.ruru_never_save || [];
  return neverList.includes(origin);
}

function showNotification(message: string): void {
  const notification = document.createElement('div');
  notification.style.cssText = `
    position: fixed;
    top: 20px;
    right: 20px;
    z-index: 2147483647;
    background: #333;
    color: white;
    padding: 12px 20px;
    border-radius: 6px;
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    font-size: 14px;
    box-shadow: 0 4px 12px rgba(0,0,0,0.2);
    animation: slideIn 0.2s ease-out;
  `;
  notification.textContent = message;
  document.body.appendChild(notification);
  setTimeout(() => notification.remove(), 3000);
}

function createPasswordGeneratorButton(passwordField: HTMLInputElement): HTMLButtonElement {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'ruru-password-generator';
  btn.textContent = '🔑';
  btn.title = 'Generate secure password';
  btn.style.cssText = `
    position: absolute;
    right: 8px;
    top: 50%;
    transform: translateY(-50%);
    background: #0066cc;
    color: white;
    border: none;
    border-radius: 4px;
    width: 32px;
    height: 32px;
    cursor: pointer;
    font-size: 16px;
    display: flex;
    align-items: center;
    justify-content: center;
    z-index: 2147483646;
  `;

  btn.addEventListener('click', async () => {
    const response = await new Promise<{ success: boolean; password?: string }>(resolve => {
      chrome.runtime.sendMessage(
        {
          type: 'GENERATE_PASSWORD',
          options: { length: 16, uppercase: true, lowercase: true, numbers: true, symbols: true },
        },
        resolve
      );
    });

    if (response?.success && response.password) {
      passwordField.value = response.password;
      passwordField.dispatchEvent(new Event('input', { bubbles: true }));
      passwordField.dispatchEvent(new Event('change', { bubbles: true }));
      showNotification('Generated secure password');
    }
  });

  return btn;
}

function attachGeneratorToSignupForms(): void {
  const forms = findSignupForms();
  for (const form of forms) {
    if (
      form.passwordField &&
      form.passwordField.parentElement &&
      !querySelector<Element>(form.passwordField.parentElement, '.ruru-password-generator')
    ) {
      const wrapper = form.passwordField.parentElement;
      if (wrapper && getComputedStyle(wrapper).position === 'static') {
        wrapper.style.position = 'relative';
      }
      const btn = createPasswordGeneratorButton(form.passwordField);
      wrapper?.appendChild(btn);
    }
  }
}

async function handleFormSubmit(form: HTMLFormElement): Promise<void> {
  const origin = getPageOrigin();
  if (await isNeverListed(origin)) return;

  const match = matchedCredentials.get(form);
  if (!match) return;

  const usernameField = match.usernameField;
  const passwordField = match.passwordField;
  const submittedUsername = usernameField.value;
  const submittedPassword = passwordField.value;

  if (!submittedUsername || !submittedPassword) return;

  const isUpdate = match.item.password !== submittedPassword;
  showSavePrompt(form, usernameField, passwordField, isUpdate);
}

async function scanAndMatchForms(): Promise<void> {
  if (!isTopFrame()) return;

  const origin = getPageOrigin();
  const credentials = await getMatchingCredentials(origin);
  if (credentials.length === 0) return;

  const forms = findLoginForms();
  for (const form of forms) {
    if (!form.usernameField || !form.passwordField) continue;

    for (const credential of credentials) {
      if (credential.username && credential.password) {
        matchedCredentials.set(form.form, {
          item: credential,
          usernameField: form.usernameField,
          passwordField: form.passwordField,
        });

        if (form.form.dataset.ruruListenerAttached !== 'true') {
          form.form.dataset.ruruListenerAttached = 'true';
          form.form.addEventListener('submit', () => handleFormSubmit(form.form), true);
        }
        break;
      }
    }
  }

  attachGeneratorToSignupForms();
}

function setupMessageListener(): void {
  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message.type === 'AUTOFILL_CREDENTIAL') {
      if (!isTopFrame()) {
        sendResponse({ success: false, error: 'Autofill only allowed in top frame' });
        return;
      }
      const { itemId } = message;
      for (const [, match] of matchedCredentials.entries()) {
        if (match.item.id === itemId) {
          fillCredentials(match);
          sendResponse({ success: true });
          return;
        }
      }
      sendResponse({ success: false, error: 'Credential not found' });
      return;
    }

    if (message.type === 'GET_PAGE_CREDENTIALS') {
      const origin = getPageOrigin();
      getMatchingCredentials(origin).then(credentials => {
        sendResponse({ success: true, credentials });
      });
      return true;
    }

    if (message.type === 'SCAN_FORMS') {
      scanAndMatchForms().then(() => {
        sendResponse({ success: true });
      });
      return true;
    }
  });
}

function init(): void {
  if (typeof chrome === 'undefined' || !chrome.runtime || !chrome.runtime.onMessage) {
    return;
  }
  setupMessageListener();
  attachGeneratorToSignupForms();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', init);
} else {
  init();
}
