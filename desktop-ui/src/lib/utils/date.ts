// SPDX-License-Identifier: AGPL-3.0-only
// Shared date formatting utilities

export function formatTime(iso?: string): string {
  if (!iso) return 'Never';
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}
