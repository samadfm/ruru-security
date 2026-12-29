const PWNED_PASSWORDS_API = 'https://api.pwnedpasswords.com/range/';
const CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const RATE_LIMIT_DELAY_MS = 1500;

interface PwnedResult {
  suffix: string;
  count: number;
}

interface WatchtowerCacheEntry {
  prefix: string;
  results: PwnedResult[];
  timestamp: number;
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

const prefixCache = new Map<string, WatchtowerCacheEntry>();
const lastRequestTime = new Map<string, number>();

function sha1Hex(data: Uint8Array): Promise<string> {
  return crypto.subtle.digest('SHA-1', data as BufferSource).then(buffer => {
    const bytes = new Uint8Array(buffer);
    return Array.from(bytes)
      .map(b => b.toString(16).padStart(2, '0'))
      .join('')
      .toUpperCase();
  });
}

function isWeakPassword(password: string): { weak: boolean; reasons: string[] } {
  const reasons: string[] = [];

  if (password.length < 12) {
    reasons.push('Less than 12 characters');
  }

  if (!/[A-Z]/.test(password)) {
    reasons.push('No uppercase letters');
  }

  if (!/[a-z]/.test(password)) {
    reasons.push('No lowercase letters');
  }

  if (!/[0-9]/.test(password)) {
    reasons.push('No numbers');
  }

  if (!/[^A-Za-z0-9]/.test(password)) {
    reasons.push('No symbols');
  }

  const commonPatterns = [
    /123456/,
    /password/i,
    /qwerty/i,
    /abc123/i,
    /admin/i,
    /welcome/i,
    /letmein/i,
    /monkey/i,
    /dragon/i,
    /master/i,
  ];

  for (const pattern of commonPatterns) {
    if (pattern.test(password)) {
      reasons.push('Contains common pattern');
      break;
    }
  }

  const repeatedChars = /(.)\1{3,}/.test(password);
  if (repeatedChars) {
    reasons.push('Repeated characters');
  }

  return {
    weak: reasons.length > 0,
    reasons,
  };
}

async function fetchPwnedRange(prefix: string): Promise<PwnedResult[]> {
  const now = Date.now();
  const lastTime = lastRequestTime.get(prefix) || 0;
  const elapsed = now - lastTime;

  if (elapsed < RATE_LIMIT_DELAY_MS) {
    await new Promise(resolve => setTimeout(resolve, RATE_LIMIT_DELAY_MS - elapsed));
  }

  lastRequestTime.set(prefix, Date.now());

  const response = await fetch(`${PWNED_PASSWORDS_API}${prefix}`, {
    headers: {
      'Add-Padding': 'true',
      'User-Agent': 'Ruru Password Vault Watchtower',
    },
  });

  if (!response.ok) {
    throw new Error(`Pwned Passwords API error: ${response.status}`);
  }

  const text = await response.text();
  const results: PwnedResult[] = [];

  for (const line of text.trim().split('\n')) {
    if (!line) continue;
    const [suffix, countStr] = line.split(':');
    if (suffix && countStr) {
      results.push({ suffix: suffix.trim(), count: parseInt(countStr.trim(), 10) });
    }
  }

  return results;
}

async function checkPasswordBreach(password: string): Promise<number> {
  const encoder = new TextEncoder();
  const passwordBytes = encoder.encode(password);
  const hash = await sha1Hex(passwordBytes);
  const prefix = hash.slice(0, 5);
  const suffix = hash.slice(5);

  let cacheEntry = prefixCache.get(prefix);

  if (!cacheEntry || Date.now() - cacheEntry.timestamp > CACHE_TTL_MS) {
    const results = await fetchPwnedRange(prefix);
    cacheEntry = {
      prefix,
      results,
      timestamp: Date.now(),
    };
    prefixCache.set(prefix, cacheEntry);
  }

  const match = cacheEntry.results.find(r => r.suffix === suffix);
  return match ? match.count : 0;
}

function findReusedPasswords(
  items: Map<
    string,
    { id: string; type: string; password?: string; title: string; username?: string; url?: string }
  >
): Set<string> {
  const passwordMap = new Map<string, string[]>();

  for (const item of items.values()) {
    if (item.type === 'password' && item.password) {
      const existing = passwordMap.get(item.password) || [];
      existing.push(item.id);
      passwordMap.set(item.password, existing);
    }
  }

  const reusedIds = new Set<string>();
  for (const [, ids] of passwordMap.entries()) {
    if (ids.length > 1) {
      for (const id of ids) {
        reusedIds.add(id);
      }
    }
  }

  return reusedIds;
}

export async function runWatchtowerCheck(
  items: Map<
    string,
    { id: string; type: string; password?: string; title: string; username?: string; url?: string }
  >,
  onlineCheckEnabled: boolean
): Promise<WatchtowerReport> {
  const itemResults: WatchtowerItemResult[] = [];
  const reusedIds = findReusedPasswords(items);

  for (const item of items.values()) {
    if (item.type !== 'password' || !item.password) {
      continue;
    }

    const weakCheck = isWeakPassword(item.password);
    let breachCount = 0;

    if (onlineCheckEnabled) {
      try {
        breachCount = await checkPasswordBreach(item.password);
      } catch {
        breachCount = -1;
      }
    }

    itemResults.push({
      itemId: item.id,
      title: item.title,
      username: item.username,
      url: item.url,
      leaked: breachCount > 0,
      breachCount: breachCount > 0 ? breachCount : 0,
      reused: reusedIds.has(item.id),
      weak: weakCheck.weak,
      weakReasons: weakCheck.reasons,
    });
  }

  const leakedCount = itemResults.filter(r => r.leaked).length;
  const reusedCount = itemResults.filter(r => r.reused).length;
  const weakCount = itemResults.filter(r => r.weak).length;

  return {
    items: itemResults,
    leakedCount,
    reusedCount,
    weakCount,
    lastRun: Date.now(),
  };
}

export function getWatchtowerCacheStats(): { prefixCount: number; oldestEntry: number | null } {
  let oldest: number | null = null;
  for (const entry of prefixCache.values()) {
    if (oldest === null || entry.timestamp < oldest) {
      oldest = entry.timestamp;
    }
  }
  return { prefixCount: prefixCache.size, oldestEntry: oldest };
}

export function clearWatchtowerCache(): void {
  prefixCache.clear();
  lastRequestTime.clear();
}

export { isWeakPassword };
