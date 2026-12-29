// SPDX-License-Identifier: AGPL-3.0-only
// Pure vault health helpers. No imports, no side effects, easy to unit test
// in isolation from any UI or crypto code.

export interface VaultItem {
  readonly id: string;
  readonly password: string;
  readonly updatedAt?: string;
}

const lower = /[a-z]/;
const upper = /[A-Z]/;
const digit = /[0-9]/;
const symbol = /[^a-zA-Z0-9]/;

// Scores 0 to 4 from length and character classes so a weak password is easy
// to spot without showing the user the password itself.
export function passwordStrength(pw: string): number {
  if (typeof pw !== 'string') return 0;
  let score = 0;
  if (pw.length >= 8) score += 1;
  if (pw.length >= 12) score += 1;
  if (lower.test(pw)) score += 1;
  if (upper.test(pw)) score += 1;
  if (digit.test(pw)) score += 1;
  if (symbol.test(pw)) score += 1;
  return Math.min(4, score);
}

// Groups of item ids that share one password. Only groups with more than one
// item are returned; unique passwords produce no group.
export function findReused(items: readonly VaultItem[]): string[][] {
  const byPassword = new Map<string, string[]>();
  for (const item of items) {
    const group = byPassword.get(item.password);
    if (group) {
      group.push(item.id);
    } else {
      byPassword.set(item.password, [item.id]);
    }
  }
  const reused: string[][] = [];
  for (const group of byPassword.values()) {
    if (group.length > 1) reused.push(group);
  }
  return reused;
}

// True when the item was last updated more than days ago. Items without a
// usable updatedAt are not flagged: unknown age is treated as not old.
export function isOld(item: VaultItem, days: number): boolean {
  if (!item.updatedAt) return false;
  const updated = new Date(item.updatedAt).getTime();
  if (Number.isNaN(updated)) return false;
  const cutoff = Date.now() - days * 24 * 60 * 60 * 1000;
  return updated < cutoff;
}
