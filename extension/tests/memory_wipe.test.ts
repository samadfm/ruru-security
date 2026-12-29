import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

describe('INV-MEMORY-1: zeroBytes zeros buffer', () => {
  let zeroBytes: (bytes: Uint8Array) => void;

  beforeEach(async () => {
    vi.resetModules();

    global.crypto = {
      getRandomValues: vi.fn((arr: Uint8Array) => {
        for (let i = 0; i < arr.length; i++) arr[i] = Math.floor(Math.random() * 256);
        return arr;
      }),
      randomUUID: vi.fn(() => 'test-uuid'),
      subtle: {
        importKey: vi.fn(),
        deriveBits: vi.fn(),
      },
    };

    vi.doMock('libsodium-wrappers-sumo', () => ({
      ready: Promise.resolve(),
      randombytes_buf: (len: number) => new Uint8Array(len).fill(1),
      crypto_pwhash: () => new Uint8Array(32).fill(2),
      crypto_box_keypair: () => ({ publicKey: new Uint8Array(32).fill(3), privateKey: new Uint8Array(32).fill(4) }),
      crypto_box_seal: () => new Uint8Array(32 + 32 + 16).fill(5),
      crypto_box_seal_open: () => new Uint8Array(32).fill(6),
      crypto_scalarmult_base: () => new Uint8Array(32).fill(7),
      crypto_aead_xchacha20poly1305_ietf_encrypt: (plaintext: Uint8Array, aad: Uint8Array, _: null, nonce: Uint8Array, key: Uint8Array) => new Uint8Array(plaintext.length + 16).fill(8),
      crypto_aead_xchacha20poly1305_ietf_decrypt: (aad: Uint8Array, ciphertext: Uint8Array, _: null, nonce: Uint8Array, key: Uint8Array) => new Uint8Array(ciphertext.length - 16).fill(9),
      crypto_pwhash_ALG_ARGON2ID13: 1,
    }));

    const backgroundModule = await import('../src/background/index');
    zeroBytes = backgroundModule.__testZeroBytes;
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('zeros all bytes in buffer (INV-MEMORY-1)', () => {
    const buffer = new Uint8Array(32).fill(42);
    zeroBytes(buffer);
    expect(buffer.every(b => b === 0)).toBe(true);
  });

  it('handles empty buffer', () => {
    const buffer = new Uint8Array(0);
    zeroBytes(buffer);
    expect(buffer.length).toBe(0);
  });

  it('handles buffer with mixed values', () => {
    const buffer = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
    zeroBytes(buffer);
    expect(buffer.every(b => b === 0)).toBe(true);
  });
});

describe('INV-MEMORY-1: lockVault zeros wrapping key', () => {
  let lockVault: () => Promise<{ success: boolean }>;
  let zeroBytes: (bytes: Uint8Array) => void;
  let testState: { session: any; autoLockAlarmName: string };
  let originalChrome: any;

  beforeEach(async () => {
    vi.resetModules();
    vi.clearAllMocks();
    originalChrome = global.chrome;

    global.chrome = {
      runtime: {
        id: 'test-extension-id',
        getURL: vi.fn((path: string) => `chrome-extension://test-extension-id/${path}`),
        onMessage: { addListener: vi.fn() },
        sendMessage: vi.fn().mockResolvedValue(undefined),
        onInstalled: { addListener: vi.fn() },
        onStartup: { addListener: vi.fn() },
      },
      alarms: { create: vi.fn(), onAlarm: { addListener: vi.fn() } },
      storage: {
        local: { get: vi.fn(), set: vi.fn(), remove: vi.fn() },
        session: { get: vi.fn(), set: vi.fn(), setAccessLevel: vi.fn() },
      },
    };

    global.crypto = {
      getRandomValues: vi.fn((arr: Uint8Array) => {
        for (let i = 0; i < arr.length; i++) arr[i] = Math.floor(Math.random() * 256);
        return arr;
      }),
      randomUUID: vi.fn(() => 'test-uuid'),
      subtle: {
        importKey: vi.fn(),
        deriveBits: vi.fn(),
      },
    };

    vi.doMock('libsodium-wrappers-sumo', () => ({
      ready: Promise.resolve(),
      randombytes_buf: (len: number) => new Uint8Array(len).fill(1),
      crypto_pwhash: () => new Uint8Array(32).fill(2),
      crypto_box_keypair: () => ({ publicKey: new Uint8Array(32).fill(3), privateKey: new Uint8Array(32).fill(4) }),
      crypto_box_seal: () => new Uint8Array(32 + 32 + 16).fill(5),
      crypto_box_seal_open: () => new Uint8Array(32).fill(6),
      crypto_scalarmult_base: () => new Uint8Array(32).fill(7),
      crypto_aead_xchacha20poly1305_ietf_encrypt: (plaintext: Uint8Array, aad: Uint8Array, _: null, nonce: Uint8Array, key: Uint8Array) => new Uint8Array(plaintext.length + 16).fill(8),
      crypto_aead_xchacha20poly1305_ietf_decrypt: (aad: Uint8Array, ciphertext: Uint8Array, _: null, nonce: Uint8Array, key: Uint8Array) => new Uint8Array(ciphertext.length - 16).fill(9),
      crypto_pwhash_ALG_ARGON2ID13: 1,
    }));

    const backgroundModule = await import('../src/background/index');
    lockVault = backgroundModule.__testLockVault;
    zeroBytes = backgroundModule.__testZeroBytes;
    testState = backgroundModule.__testState;
  });

  afterEach(() => {
    global.chrome = originalChrome;
    vi.restoreAllMocks();
  });

  it('zeros wrapping key and clears session (INV-MEMORY-1)', async () => {
    // Create a mock session with wrapping key
    const wrappingKey = new Uint8Array(32).fill(42);
    testState.session = {
      vault_header: { id: 'test', tenant_id: 'tenant1' },
      vault_type: 'personal',
      wrapping_key: wrappingKey,
      items: new Map(),
      locked: false,
      last_access: Date.now(),
    };

    await lockVault();

    // Verify wrapping key was zeroed
    expect(wrappingKey.every(b => b === 0)).toBe(true);
    expect(testState.session).toBeNull();
  });
});

describe('INV-MEMORY-2: checkAutoLock logic', () => {
  let checkAutoLock: () => Promise<void>;
  let testState: { session: any; autoLockAlarmName: string };
  let originalChrome: any;

  beforeEach(async () => {
    vi.resetModules();
    vi.clearAllMocks();
    originalChrome = global.chrome;

    global.chrome = {
      runtime: {
        id: 'test-extension-id',
        getURL: vi.fn((path: string) => `chrome-extension://test-extension-id/${path}`),
        onMessage: { addListener: vi.fn() },
        sendMessage: vi.fn().mockResolvedValue(undefined),
        onInstalled: { addListener: vi.fn() },
        onStartup: { addListener: vi.fn() },
      },
      alarms: { create: vi.fn(), onAlarm: { addListener: vi.fn() } },
      storage: {
        local: { get: vi.fn(), set: vi.fn() },
        session: { get: vi.fn(), set: vi.fn(), setAccessLevel: vi.fn() },
      },
    };

    global.crypto = {
      getRandomValues: vi.fn((arr: Uint8Array) => {
        for (let i = 0; i < arr.length; i++) arr[i] = Math.floor(Math.random() * 256);
        return arr;
      }),
      randomUUID: vi.fn(() => 'test-uuid'),
      subtle: {
        importKey: vi.fn(),
        deriveBits: vi.fn(),
      },
    };

    vi.doMock('libsodium-wrappers-sumo', () => ({
      ready: Promise.resolve(),
      randombytes_buf: (len: number) => new Uint8Array(len).fill(1),
      crypto_pwhash: () => new Uint8Array(32).fill(2),
      crypto_box_keypair: () => ({ publicKey: new Uint8Array(32).fill(3), privateKey: new Uint8Array(32).fill(4) }),
      crypto_box_seal: () => new Uint8Array(32 + 32 + 16).fill(5),
      crypto_box_seal_open: () => new Uint8Array(32).fill(6),
      crypto_scalarmult_base: () => new Uint8Array(32).fill(7),
      crypto_aead_xchacha20poly1305_ietf_encrypt: (plaintext: Uint8Array, aad: Uint8Array, _: null, nonce: Uint8Array, key: Uint8Array) => new Uint8Array(plaintext.length + 16).fill(8),
      crypto_aead_xchacha20poly1305_ietf_decrypt: (aad: Uint8Array, ciphertext: Uint8Array, _: null, nonce: Uint8Array, key: Uint8Array) => new Uint8Array(ciphertext.length - 16).fill(9),
      crypto_pwhash_ALG_ARGON2ID13: 1,
    }));

    // Mock the storage functions
    const mockGetAutoLockTimeout = vi.fn().mockResolvedValue(15);
    const mockGetLastActivity = vi.fn().mockResolvedValue(Date.now());
    const mockSetVaultLocked = vi.fn().mockResolvedValue(undefined);
    const mockSetCurrentVaultHeaderId = vi.fn().mockResolvedValue(undefined);
    const mockSetCurrentVaultType = vi.fn().mockResolvedValue(undefined);
    const mockUpdateLastActivity = vi.fn().mockResolvedValue(undefined);

    vi.doMock('../src/shared/api/client', () => ({
      getAutoLockTimeout: mockGetAutoLockTimeout,
      getLastActivity: mockGetLastActivity,
      setVaultLocked: mockSetVaultLocked,
      setCurrentVaultHeaderId: mockSetCurrentVaultHeaderId,
      setCurrentVaultType: mockSetCurrentVaultType,
      updateLastActivity: mockUpdateLastActivity,
    }));

    const backgroundModule = await import('../src/background/index');
    checkAutoLock = backgroundModule.__testCheckAutoLock;
    testState = backgroundModule.__testState;
  });

  afterEach(() => {
    global.chrome = originalChrome;
    vi.restoreAllMocks();
  });

  it('does not lock when timeout not reached (INV-MEMORY-2)', async () => {
    const { getLastActivity } = await import('../src/shared/api/client');
    (getLastActivity as any).mockResolvedValue(Date.now() - 5 * 60 * 1000);

    testState.session = {
      vault_header: { id: 'test', tenant_id: 'tenant1' },
      vault_type: 'personal',
      wrapping_key: new Uint8Array(32),
      items: new Map(),
      locked: false,
      last_access: Date.now(),
    };

    await checkAutoLock();

    const { setVaultLocked } = await import('../src/shared/api/client');
    expect(setVaultLocked).not.toHaveBeenCalled();
    expect(testState.session).not.toBeNull();
  });

  it('locks when timeout reached (INV-MEMORY-2)', async () => {
    const { getLastActivity } = await import('../src/shared/api/client');
    (getLastActivity as any).mockResolvedValue(Date.now() - 20 * 60 * 1000);

    testState.session = {
      vault_header: { id: 'test', tenant_id: 'tenant1' },
      vault_type: 'personal',
      wrapping_key: new Uint8Array(32),
      items: new Map(),
      locked: false,
      last_access: Date.now(),
    };

    await checkAutoLock();

    const { setVaultLocked } = await import('../src/shared/api/client');
    expect(setVaultLocked).toHaveBeenCalledWith(true);
    expect(testState.session).toBeNull();
  });

  it('does not lock when vault already locked', async () => {
    const { getLastActivity } = await import('../src/shared/api/client');
    (getLastActivity as any).mockResolvedValue(Date.now() - 20 * 60 * 1000);

    testState.session = { locked: true };

    await checkAutoLock();

    const { setVaultLocked } = await import('../src/shared/api/client');
    expect(setVaultLocked).not.toHaveBeenCalled();
  });
});

describe('INV-MEMORY-3: checkIdleLock logic', () => {
  let checkIdleLock: () => Promise<void>;
  let testState: { session: any; autoLockAlarmName: string };
  let originalChrome: any;

  beforeEach(async () => {
    vi.resetModules();
    vi.clearAllMocks();
    originalChrome = global.chrome;

    global.chrome = {
      runtime: {
        id: 'test-extension-id',
        getURL: vi.fn((path: string) => `chrome-extension://test-extension-id/${path}`),
        onMessage: { addListener: vi.fn() },
        sendMessage: vi.fn().mockResolvedValue(undefined),
        onInstalled: { addListener: vi.fn() },
        onStartup: { addListener: vi.fn() },
      },
      alarms: { create: vi.fn(), onAlarm: { addListener: vi.fn() } },
      storage: {
        local: { get: vi.fn(), set: vi.fn() },
        session: { get: vi.fn(), set: vi.fn(), setAccessLevel: vi.fn() },
      },
    };

    global.crypto = {
      getRandomValues: vi.fn((arr: Uint8Array) => {
        for (let i = 0; i < arr.length; i++) arr[i] = Math.floor(Math.random() * 256);
        return arr;
      }),
      randomUUID: vi.fn(() => 'test-uuid'),
      subtle: {
        importKey: vi.fn(),
        deriveBits: vi.fn(),
      },
    };

    vi.doMock('libsodium-wrappers-sumo', () => ({
      ready: Promise.resolve(),
      randombytes_buf: (len: number) => new Uint8Array(len).fill(1),
      crypto_pwhash: () => new Uint8Array(32).fill(2),
      crypto_box_keypair: () => ({ publicKey: new Uint8Array(32).fill(3), privateKey: new Uint8Array(32).fill(4) }),
      crypto_box_seal: () => new Uint8Array(32 + 32 + 16).fill(5),
      crypto_box_seal_open: () => new Uint8Array(32).fill(6),
      crypto_scalarmult_base: () => new Uint8Array(32).fill(7),
      crypto_aead_xchacha20poly1305_ietf_encrypt: (plaintext: Uint8Array, aad: Uint8Array, _: null, nonce: Uint8Array, key: Uint8Array) => new Uint8Array(plaintext.length + 16).fill(8),
      crypto_aead_xchacha20poly1305_ietf_decrypt: (aad: Uint8Array, ciphertext: Uint8Array, _: null, nonce: Uint8Array, key: Uint8Array) => new Uint8Array(ciphertext.length - 16).fill(9),
      crypto_pwhash_ALG_ARGON2ID13: 1,
    }));

    // Mock the storage functions
    const mockGetAutoLockTimeout = vi.fn().mockResolvedValue(15);
    const mockGetLastActivity = vi.fn().mockResolvedValue(Date.now());
    const mockSetVaultLocked = vi.fn().mockResolvedValue(undefined);
    const mockSetCurrentVaultHeaderId = vi.fn().mockResolvedValue(undefined);
    const mockSetCurrentVaultType = vi.fn().mockResolvedValue(undefined);
    const mockUpdateLastActivity = vi.fn().mockResolvedValue(undefined);

    vi.doMock('../src/shared/api/client', () => ({
      getAutoLockTimeout: mockGetAutoLockTimeout,
      getLastActivity: mockGetLastActivity,
      setVaultLocked: mockSetVaultLocked,
      setCurrentVaultHeaderId: mockSetCurrentVaultHeaderId,
      setCurrentVaultType: mockSetCurrentVaultType,
      updateLastActivity: mockUpdateLastActivity,
    }));

    const backgroundModule = await import('../src/background/index');
    checkIdleLock = backgroundModule.__testCheckIdleLock;
    testState = backgroundModule.__testState;
  });

  afterEach(() => {
    global.chrome = originalChrome;
    vi.restoreAllMocks();
  });

  it('does not lock when timeout not reached (INV-MEMORY-3)', async () => {
    const { getLastActivity } = await import('../src/shared/api/client');
    (getLastActivity as any).mockResolvedValue(Date.now() - 5 * 60 * 1000);

    testState.session = {
      vault_header: { id: 'test', tenant_id: 'tenant1' },
      vault_type: 'personal',
      wrapping_key: new Uint8Array(32),
      items: new Map(),
      locked: false,
      last_access: Date.now(),
    };

    await checkIdleLock();

    const { setVaultLocked } = await import('../src/shared/api/client');
    expect(setVaultLocked).not.toHaveBeenCalled();
    expect(testState.session).not.toBeNull();
  });

  it('locks and sends VAULT_LOCKED message when timeout reached (INV-MEMORY-3)', async () => {
    const { getLastActivity } = await import('../src/shared/api/client');
    (getLastActivity as any).mockResolvedValue(Date.now() - 20 * 60 * 1000);

    testState.session = {
      vault_header: { id: 'test', tenant_id: 'tenant1' },
      vault_type: 'personal',
      wrapping_key: new Uint8Array(32),
      items: new Map(),
      locked: false,
      last_access: Date.now(),
    };

    await checkIdleLock();

    const { setVaultLocked } = await import('../src/shared/api/client');
    expect(setVaultLocked).toHaveBeenCalledWith(true);
    expect(testState.session).toBeNull();
    expect(global.chrome.runtime.sendMessage).toHaveBeenCalledWith({ type: 'VAULT_LOCKED' });
  });

  it('does not lock when vault already locked', async () => {
    const { getLastActivity } = await import('../src/shared/api/client');
    (getLastActivity as any).mockResolvedValue(Date.now() - 20 * 60 * 1000);

    testState.session = { locked: true };

    await checkIdleLock();

    const { setVaultLocked } = await import('../src/shared/api/client');
    expect(setVaultLocked).not.toHaveBeenCalled();
    expect(global.chrome.runtime.sendMessage).not.toHaveBeenCalled();
  });
});