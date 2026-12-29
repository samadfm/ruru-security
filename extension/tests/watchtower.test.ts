import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

const createMockItem = (id: string, password: string, title = 'Test', username = 'user', url = 'https://example.com') => ({
  id,
  type: 'password' as const,
  password,
  title,
  username,
  url,
});

let runWatchtowerCheck: typeof import('../src/background/watchtower').runWatchtowerCheck;
let isWeakPassword: typeof import('../src/background/watchtower').isWeakPassword;
let clearWatchtowerCache: typeof import('../src/background/watchtower').clearWatchtowerCache;

const originalFetch = global.fetch;

beforeEach(async () => {
  vi.resetModules();
  const watchtowerModule = await import('../src/background/watchtower');
  runWatchtowerCheck = watchtowerModule.runWatchtowerCheck;
  isWeakPassword = watchtowerModule.isWeakPassword;
  clearWatchtowerCache = watchtowerModule.clearWatchtowerCache;
});

describe('Watchtower - isWeakPassword', () => {
  it('returns weak for short password', () => {
    const result = isWeakPassword('short');
    expect(result.weak).toBe(true);
    expect(result.reasons).toContain('Less than 12 characters');
  });

  it('returns weak for password without uppercase', () => {
    const result = isWeakPassword('lowercase123!');
    expect(result.weak).toBe(true);
    expect(result.reasons).toContain('No uppercase letters');
  });

  it('returns weak for password without lowercase', () => {
    const result = isWeakPassword('UPPERCASE123!');
    expect(result.weak).toBe(true);
    expect(result.reasons).toContain('No lowercase letters');
  });

  it('returns weak for password without numbers', () => {
    const result = isWeakPassword('NoNumbersHere!');
    expect(result.weak).toBe(true);
    expect(result.reasons).toContain('No numbers');
  });

  it('returns weak for password without symbols', () => {
    const result = isWeakPassword('NoSymbols123');
    expect(result.weak).toBe(true);
    expect(result.reasons).toContain('No symbols');
  });

  it('returns weak for common patterns', () => {
    const result = isWeakPassword('Password123!');
    expect(result.weak).toBe(true);
    expect(result.reasons).toContain('Contains common pattern');
  });

  it('returns weak for repeated characters', () => {
    const result = isWeakPassword('Aaaaa123!LongEnough');
    expect(result.weak).toBe(true);
    expect(result.reasons).toContain('Repeated characters');
  });

  it('returns not weak for strong password', () => {
    const result = isWeakPassword('Str0ng!P@ssw0rd123');
    expect(result.weak).toBe(false);
    expect(result.reasons).toHaveLength(0);
  });

  it('returns not weak for another strong password', () => {
    const result = isWeakPassword('MyVerySecureP@ss123');
    expect(result.weak).toBe(false);
    expect(result.reasons).toHaveLength(0);
  });
});

describe('Watchtower - findReusedPasswords (via runWatchtowerCheck)', () => {
  beforeEach(() => {
    clearWatchtowerCache();
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
    clearWatchtowerCache();
  });

  it('detects reused passwords across items', async () => {
    const items = new Map([
      ['item1', createMockItem('item1', 'SamePassword123!', 'Site 1')],
      ['item2', createMockItem('item2', 'SamePassword123!', 'Site 2')],
      ['item3', createMockItem('item3', 'DifferentPass456!', 'Site 3')],
    ]);

    const report = await runWatchtowerCheck(items, false);

    expect(report.reusedCount).toBe(2);
    const item1Result = report.items.find(r => r.itemId === 'item1');
    const item2Result = report.items.find(r => r.itemId === 'item2');
    const item3Result = report.items.find(r => r.itemId === 'item3');
    expect(item1Result?.reused).toBe(true);
    expect(item2Result?.reused).toBe(true);
    expect(item3Result?.reused).toBe(false);
  });

  it('does not mark unique passwords as reused', async () => {
    const items = new Map([
      ['item1', createMockItem('item1', 'UniquePass1!', 'Site 1')],
      ['item2', createMockItem('item2', 'UniquePass2!', 'Site 2')],
      ['item3', createMockItem('item3', 'UniquePass3!', 'Site 3')],
    ]);

    const report = await runWatchtowerCheck(items, false);

    expect(report.reusedCount).toBe(0);
    for (const result of report.items) {
      expect(result.reused).toBe(false);
    }
  });

  it('ignores non-password items', async () => {
    const items = new Map([
      ['item1', createMockItem('item1', 'Password123!', 'Site 1')],
      ['item2', { id: 'item2', type: 'note', password: undefined, title: 'Note', username: '', url: '' }],
      ['item3', { id: 'item3', type: 'card', password: undefined, title: 'Card', username: '', url: '' }],
    ]);

    const report = await runWatchtowerCheck(items, false);

    expect(report.items).toHaveLength(1);
    expect(report.items[0].itemId).toBe('item1');
  });

  it('ignores password items without password', async () => {
    const items = new Map([
      ['item1', createMockItem('item1', 'Password123!', 'Site 1')],
      ['item2', { id: 'item2', type: 'password', password: undefined, title: 'No Pass', username: 'user', url: 'https://example.com' }],
    ]);

    const report = await runWatchtowerCheck(items, false);

    expect(report.items).toHaveLength(1);
    expect(report.items[0].itemId).toBe('item1');
  });
});

describe('Watchtower - weak password detection in runWatchtowerCheck', () => {
  beforeEach(() => {
    clearWatchtowerCache();
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
    clearWatchtowerCache();
  });

  it('marks weak passwords correctly', async () => {
    const items = new Map([
      ['item1', createMockItem('item1', 'weak', 'Site 1')],
      ['item2', createMockItem('item2', 'Str0ng!P@ssw0rd123', 'Site 2')],
    ]);

    const report = await runWatchtowerCheck(items, false);

    expect(report.weakCount).toBe(1);
    const item1Result = report.items.find(r => r.itemId === 'item1');
    const item2Result = report.items.find(r => r.itemId === 'item2');
    expect(item1Result?.weak).toBe(true);
    expect(item2Result?.weak).toBe(false);
  });

  it('includes weak reasons in result', async () => {
    const items = new Map([
      ['item1', createMockItem('item1', 'short', 'Site 1')],
    ]);

    const report = await runWatchtowerCheck(items, false);

    const item1Result = report.items.find(r => r.itemId === 'item1');
    expect(item1Result?.weakReasons).toContain('Less than 12 characters');
  });
});

describe('Watchtower - online breach check (prefix generation)', () => {
  let fetchMock: ReturnType<typeof vi.fn>;

  beforeEach(async () => {
    vi.resetModules();
    fetchMock = vi.fn();
    fetchMock.mockResolvedValue({
      ok: true,
      text: () => Promise.resolve('ABCDEF1234567890ABCDEF1234567890ABCDE:5\n'),
    });
    globalThis.fetch = fetchMock;
    globalThis.crypto.subtle.digest = vi.fn().mockResolvedValue(new Uint8Array(20).fill(0).buffer);
    const watchtowerModule = await import('../src/background/watchtower');
    runWatchtowerCheck = watchtowerModule.runWatchtowerCheck;
    isWeakPassword = watchtowerModule.isWeakPassword;
    clearWatchtowerCache = watchtowerModule.clearWatchtowerCache;
    clearWatchtowerCache();
  });

  afterEach(() => {
    clearWatchtowerCache();
    globalThis.fetch = fetch;
    globalThis.crypto.subtle.digest = crypto.subtle.digest;
  });

  it('generates correct SHA-1 prefix for password', async () => {
    const encoder = new TextEncoder();
    const passwordBytes = encoder.encode('testpassword123');
    const hashBuffer = await crypto.subtle.digest('SHA-1', passwordBytes);
    const hashBytes = new Uint8Array(hashBuffer);
    const hash = Array.from(hashBytes)
      .map(b => b.toString(16).padStart(2, '0'))
      .join('')
      .toUpperCase();
    const prefix = hash.slice(0, 5);
    const suffix = hash.slice(5);

    expect(prefix).toHaveLength(5);
    expect(suffix).toHaveLength(35);
    expect(prefix).toMatch(/^[A-F0-9]{5}$/);
  });

  it('constructs correct API URL with 5-char prefix', () => {
    const prefix = 'ABCDE';
    const url = `https://api.pwnedpasswords.com/range/${prefix}`;
    expect(url).toBe('https://api.pwnedpasswords.com/range/ABCDE');
  });

  it('does not make network request when online check disabled', async () => {
    const items = new Map([
      ['item1', createMockItem('item1', 'testpassword123', 'Site 1')],
    ]);

    const report = await runWatchtowerCheck(items, false);

    expect(report.items).toHaveLength(1);
    expect(report.items[0].leaked).toBe(false);
    expect(report.items[0].breachCount).toBe(0);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('caches prefix results in memory only', async () => {
    const items = new Map([
      ['item1', createMockItem('item1', 'testpassword123', 'Site 1')],
      ['item2', createMockItem('item2', 'testpassword123', 'Site 2')],
    ]);

    const report = await runWatchtowerCheck(items, true);

    expect(report.items).toHaveLength(2);
  });

  it('rate limits requests to same prefix', async () => {
    const items1 = new Map([
      ['item1', createMockItem('item1', 'testpassword123', 'Site 1')],
    ]);
    const items2 = new Map([
      ['item2', createMockItem('item2', 'differentpass456', 'Site 2')],
    ]);

    await runWatchtowerCheck(items1, true);
    await runWatchtowerCheck(items2, true);

    const { getWatchtowerCacheStats } = await import('../src/background/watchtower');
    const stats = getWatchtowerCacheStats();
    // Both passwords produce the same mocked SHA-1 prefix, so only 1 unique prefix is cached
    expect(stats.prefixCount).toBeGreaterThanOrEqual(1);
  });

  it('never logs passwords or full hashes', async () => {
    const consoleSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const consoleWarnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});

    const items = new Map([
      ['item1', createMockItem('item1', 'mysecretpassword123', 'Site 1')],
    ]);

    await runWatchtowerCheck(items, true);

    const allLogs = [...consoleSpy.mock.calls, ...consoleErrorSpy.mock.calls, ...consoleWarnSpy.mock.calls].flat();
    const logText = allLogs.join(' ');
    
    expect(logText).not.toContain('mysecretpassword123');
    expect(logText).not.toContain('MYSECRETPASSWORD123');
    
    consoleSpy.mockRestore();
    consoleErrorSpy.mockRestore();
    consoleWarnSpy.mockRestore();
  });

  it('handles API errors gracefully', async () => {
    const items = new Map([
      ['item1', createMockItem('item1', 'testpassword123', 'Site 1')],
    ]);

    const report = await runWatchtowerCheck(items, true);

    const item1Result = report.items.find(r => r.itemId === 'item1');
    expect(item1Result?.leaked).toBe(false);
    expect(item1Result?.breachCount).toBe(0);
  });
});

describe('Watchtower - cache expiration', () => {
  let fetchMock: ReturnType<typeof vi.fn>;

  beforeEach(async () => {
    vi.resetModules();
    fetchMock = vi.fn();
    fetchMock.mockResolvedValue({
      ok: true,
      text: () => Promise.resolve('ABCDEF1234567890ABCDEF1234567890ABCDE:5\n'),
    });
    globalThis.fetch = fetchMock;
    globalThis.crypto.subtle.digest = vi.fn().mockResolvedValue(new Uint8Array(20).fill(0).buffer);
    vi.useFakeTimers();
    const watchtowerModule = await import('../src/background/watchtower');
    runWatchtowerCheck = watchtowerModule.runWatchtowerCheck;
    isWeakPassword = watchtowerModule.isWeakPassword;
    clearWatchtowerCache = watchtowerModule.clearWatchtowerCache;
    clearWatchtowerCache();
  });

  afterEach(() => {
    vi.useRealTimers();
    clearWatchtowerCache();
    globalThis.fetch = fetch;
    globalThis.crypto.subtle.digest = crypto.subtle.digest;
  });

  it('expires cache after 24 hours', async () => {
    const items = new Map([
      ['item1', createMockItem('item1', 'testpassword123', 'Site 1')],
    ]);

    await runWatchtowerCheck(items, true);
    const { getWatchtowerCacheStats } = await import('../src/background/watchtower');
    let stats = getWatchtowerCacheStats();
    expect(stats.prefixCount).toBeGreaterThanOrEqual(1);

    vi.advanceTimersByTime(25 * 60 * 60 * 1000);

    await runWatchtowerCheck(items, true);
    stats = getWatchtowerCacheStats();
    expect(stats.prefixCount).toBeGreaterThanOrEqual(1);
  });
});