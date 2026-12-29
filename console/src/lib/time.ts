// SPDX-License-Identifier: AGPL-3.0-only

// formatRelativeTime turns an ISO timestamp into a plain relative string such
// as "5 minutes ago" so every screen shows last seen times the same way. The
// exact time stays in the time element's title attribute. A missing or
// unparseable timestamp means the device has not checked in yet, so it shows
// "Never" instead of a broken date.
export function formatRelativeTime(iso: string): string {
  const date = new Date(iso);
  const now = new Date();
  if (!Number.isFinite(date.getTime())) return 'Never';
  const diffMs = now.getTime() - date.getTime();
  const diffMins = Math.floor(diffMs / 60000);
  const diffHours = Math.floor(diffMs / 3600000);
  const diffDays = Math.floor(diffMs / 86400000);
  if (diffMins < 1) return 'Just now';
  if (diffMins < 60) return `${diffMins} minutes ago`;
  if (diffHours < 24) return `${diffHours} hours ago`;
  return `${diffDays} days ago`;
}
