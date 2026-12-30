// SPDX-License-Identifier: AGPL-3.0-only
// Clipboard helper for vault secrets. Copies a value and clears the clipboard
// automatically after 30 seconds so copied passwords or codes do not linger.

export const CLIPBOARD_CLEAR_MS = 30_000;

let activeTimer: ReturnType<typeof setTimeout> | null = null;

export function cancelClipboardClearTimer(): void {
  if (activeTimer !== null) {
    clearTimeout(activeTimer);
    activeTimer = null;
  }
}

export async function copySecretWithAutoClear(
  value: string,
  clearAfterMs = CLIPBOARD_CLEAR_MS,
  onCleared?: () => void,
): Promise<boolean> {
  if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
    return false;
  }
  await navigator.clipboard.writeText(value);
  cancelClipboardClearTimer();
  activeTimer = setTimeout(() => {
    activeTimer = null;
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText('').catch(() => {});
    }
    onCleared?.();
  }, clearAfterMs);
  return true;
}
