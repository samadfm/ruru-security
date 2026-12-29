import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

const createMockChrome = (): any => ({
  runtime: {
    id: 'test-extension-id',
    getURL: vi.fn((path: string) => `chrome-extension://test-extension-id/${path}`),
    onMessage: {
      addListener: vi.fn(),
    },
    sendMessage: vi.fn(),
    onInstalled: { addListener: vi.fn() },
    onStartup: { addListener: vi.fn() },
  },
  alarms: {
    create: vi.fn(),
    onAlarm: { addListener: vi.fn() },
  },
  storage: {
    local: {
      get: vi.fn(),
      set: vi.fn(),
    },
  },
});

const createMockCrypto = (): any => ({
  getRandomValues: vi.fn((arr: Uint8Array) => {
    for (let i = 0; i < arr.length; i++) {
      arr[i] = Math.floor(Math.random() * 256);
    }
    return arr;
  }),
  randomUUID: vi.fn(() => 'test-uuid'),
  subtle: {
    importKey: vi.fn(),
    deriveKey: vi.fn(),
    encrypt: vi.fn(),
    decrypt: vi.fn(),
    sign: vi.fn(),
    verify: vi.fn(),
  },
});

let originalChrome: any;
let originalCrypto: any;

beforeEach(() => {
  originalChrome = global.chrome;
  originalCrypto = global.crypto;
  global.chrome = createMockChrome();
  global.crypto = createMockCrypto();
});

afterEach(() => {
  global.chrome = originalChrome;
  global.crypto = originalCrypto;
  vi.clearAllMocks();
});

describe('Background sender validation', () => {
  let handleMessage: (message: any, sender: chrome.runtime.MessageSender) => Promise<any>;
  let isExtensionPage: (sender: chrome.runtime.MessageSender) => boolean;
  let isValidSender: (sender: chrome.runtime.MessageSender) => boolean;

  beforeEach(async () => {
    vi.resetModules();

    const backgroundModule = await import('../src/background/index');
    handleMessage = (backgroundModule as any).handleMessage;
    isExtensionPage = (backgroundModule as any).isExtensionPage;
    isValidSender = (backgroundModule as any).isValidSender;
  });

  describe('isValidSender', () => {
    it('returns true for same extension id', () => {
      const sender = { id: 'test-extension-id' } as chrome.runtime.MessageSender;
      expect(isValidSender(sender)).toBe(true);
    });

    it('returns false for different extension id', () => {
      const sender = { id: 'different-extension-id' } as chrome.runtime.MessageSender;
      expect(isValidSender(sender)).toBe(false);
    });

    it('returns false for missing sender id', () => {
      const sender = {} as chrome.runtime.MessageSender;
      expect(isValidSender(sender)).toBe(false);
    });
  });

  describe('isExtensionPage', () => {
    it('returns true for extension page (no tab, extension url)', () => {
      const sender = {
        tab: undefined,
        url: 'chrome-extension://test-extension-id/popup.html',
      } as chrome.runtime.MessageSender;
      expect(isExtensionPage(sender)).toBe(true);
    });

    it('returns false for content script (has tab)', () => {
      const sender = {
        tab: { id: 1, url: 'https://example.com' } as chrome.tabs.Tab,
        url: 'chrome-extension://test-extension-id/content.js',
      } as chrome.runtime.MessageSender;
      expect(isExtensionPage(sender)).toBe(false);
    });

    it('returns false for external page', () => {
      const sender = {
        tab: undefined,
        url: 'https://example.com',
      } as chrome.runtime.MessageSender;
      expect(isExtensionPage(sender)).toBe(false);
    });

    it('returns false for missing url', () => {
      const sender = {
        tab: undefined,
      } as chrome.runtime.MessageSender;
      expect(isExtensionPage(sender)).toBe(false);
    });
  });

  describe('handleMessage sender validation', () => {
    it('rejects messages from invalid sender id', async () => {
      const sender = { id: 'malicious-extension' } as chrome.runtime.MessageSender;
      const result = await handleMessage({ type: 'GET_STATUS' }, sender);
      expect(result.success).toBe(false);
      expect(result.error).toBe('Invalid sender');
    });

    it('rejects UNLOCK_VAULT from content script', async () => {
      const sender = {
        id: 'test-extension-id',
        tab: { id: 1, url: 'https://example.com' } as chrome.tabs.Tab,
        url: 'chrome-extension://test-extension-id/content.js',
      } as chrome.runtime.MessageSender;
      const result = await handleMessage(
        { type: 'UNLOCK_VAULT', masterPassword: 'test', vaultType: 'personal' },
        sender
      );
      expect(result.success).toBe(false);
      expect(result.error).toBe('UNLOCK_VAULT only allowed from extension pages');
    });

    it('rejects GET_ITEMS from content script', async () => {
      const sender = {
        id: 'test-extension-id',
        tab: { id: 1, url: 'https://example.com' } as chrome.tabs.Tab,
        url: 'chrome-extension://test-extension-id/content.js',
      } as chrome.runtime.MessageSender;
      const result = await handleMessage({ type: 'GET_ITEMS' }, sender);
      expect(result.success).toBe(false);
      expect(result.error).toBe('GET_ITEMS only allowed from extension pages');
    });

    it('rejects ADD_ITEM from content script', async () => {
      const sender = {
        id: 'test-extension-id',
        tab: { id: 1, url: 'https://example.com' } as chrome.tabs.Tab,
        url: 'chrome-extension://test-extension-id/content.js',
      } as chrome.runtime.MessageSender;
      const result = await handleMessage(
        { type: 'ADD_ITEM', vaultHeaderId: 'test', itemType: 'password', title: 'test', itemData: {} },
        sender
      );
      expect(result.success).toBe(false);
      expect(result.error).toBe('ADD_ITEM only allowed from extension pages');
    });

    it('allows GET_CREDENTIALS_FOR_ORIGIN from content script', async () => {
      const sender = {
        id: 'test-extension-id',
        tab: { id: 1, url: 'https://example.com' } as chrome.tabs.Tab,
        url: 'chrome-extension://test-extension-id/content.js',
        origin: 'https://example.com',
      } as chrome.runtime.MessageSender;
      const result = await handleMessage({ type: 'GET_CREDENTIALS_FOR_ORIGIN' }, sender);
      expect(result.success).toBe(false);
      expect(result.error).toBe('Vault not unlocked');
    });

    it('rejects GET_CREDENTIALS_FOR_ORIGIN from extension page', async () => {
      const sender = {
        id: 'test-extension-id',
        tab: undefined,
        url: 'chrome-extension://test-extension-id/popup.html',
      } as chrome.runtime.MessageSender;
      const result = await handleMessage({ type: 'GET_CREDENTIALS_FOR_ORIGIN' }, sender);
      expect(result.success).toBe(false);
      expect(result.error).toBe('GET_CREDENTIALS_FOR_ORIGIN only allowed from content scripts');
    });

    it('allows GENERATE_PASSWORD from content script', async () => {
      const sender = {
        id: 'test-extension-id',
        tab: { id: 1, url: 'https://example.com' } as chrome.tabs.Tab,
        url: 'chrome-extension://test-extension-id/content.js',
      } as chrome.runtime.MessageSender;
      const result = await handleMessage(
        { type: 'GENERATE_PASSWORD', options: { length: 16, uppercase: true, lowercase: true, numbers: true, symbols: true } },
        sender
      );
      expect(result.success).toBe(true);
      expect(result.password).toBeDefined();
    });
  });
});

describe('generatePassword', () => {
  let generatePassword: (options: {
    length: number;
    uppercase: boolean;
    lowercase: boolean;
    numbers: boolean;
    symbols: boolean;
  }) => Promise<{ success: boolean; password?: string; error?: string }>;

  beforeEach(async () => {
    vi.resetModules();

    const backgroundModule = await import('../src/background/index');
    generatePassword = (backgroundModule as any).generatePassword;
  });

  it('generates password with specified length', async () => {
    const result = await generatePassword({
      length: 20,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true,
    });
    expect(result.success).toBe(true);
    expect(result.password).toHaveLength(20);
  });

  it('uses only lowercase and numbers when no options specified', async () => {
    const result = await generatePassword({
      length: 16,
      uppercase: false,
      lowercase: false,
      numbers: false,
      symbols: false,
    });
    expect(result.success).toBe(true);
    expect(result.password).toHaveLength(16);
    expect(result.password).toMatch(/^[a-z0-9]+$/);
  });

  it('throws when crypto.getRandomValues is not available', async () => {
    const originalGetRandomValues = global.crypto.getRandomValues;
    (global.crypto as any).getRandomValues = undefined;

    await expect(
      generatePassword({
        length: 16,
        uppercase: true,
        lowercase: true,
        numbers: true,
        symbols: true,
      })
    ).rejects.toThrow('crypto.getRandomValues is not available');

    global.crypto.getRandomValues = originalGetRandomValues;
  });

  it('rejects values outside maxByte range (rejection sampling)', async () => {
    let callCount = 0;
    const mockGetRandomValues = vi.fn((arr: Uint8Array) => {
      for (let i = 0; i < arr.length; i++) {
        if (callCount < 3) {
          arr[i] = 255;
        } else {
          arr[i] = 0;
        }
        callCount++;
      }
      return arr;
    });
    (global.crypto as any).getRandomValues = mockGetRandomValues;

    const result = await generatePassword({
      length: 1,
      uppercase: true,
      lowercase: false,
      numbers: false,
      symbols: false,
    });

    expect(callCount).toBeGreaterThan(1);
    expect(result.success).toBe(true);
    expect(result.password).toMatch(/^[ABCD]$/);

    (global.crypto as any).getRandomValues = vi.fn((arr: Uint8Array) => {
      for (let i = 0; i < arr.length; i++) {
        arr[i] = Math.floor(Math.random() * 256);
      }
      return arr;
    });
  });
});

describe('INV-MEMORY-1: lockVault zeros wrapping key', () => {
  let lockVault: () => Promise<{ success: boolean }>;
  let zeroBytes: (bytes: Uint8Array) => void;
  let testState: { session: any; autoLockAlarmName: string };
  let originalChrome: any;
  let originalCrypto: any;

  beforeEach(async () => {
    vi.resetModules();
    vi.clearAllMocks();
    originalChrome = global.chrome;
    originalCrypto = global.crypto;

    global.chrome = {
      runtime: {
        id: 'test-extension-id',
        getURL: vi.fn((path: string) => `chrome-extension://test-extension-id/${path}`),
        onMessage: { addListener: vi.fn() },
        sendMessage: vi.fn(),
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

    const backgroundModule = await import('../src/background/index');
    lockVault = backgroundModule.__testLockVault;
    zeroBytes = backgroundModule.__testZeroBytes;
    testState = backgroundModule.__testState;
  });

  afterEach(() => {
    global.chrome = originalChrome;
    global.crypto = originalCrypto;
    vi.restoreAllMocks();
  });

  it('zeros wrapping key and clears session (INV-MEMORY-1)', async () => {
    // Mock storage functions
    vi.doMock('../src/shared/api/client', () => ({
      setVaultLocked: vi.fn().mockResolvedValue(undefined),
      setCurrentVaultHeaderId: vi.fn().mockResolvedValue(undefined),
      setCurrentVaultType: vi.fn().mockResolvedValue(undefined),
      updateLastActivity: vi.fn().mockResolvedValue(undefined),
    }));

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

    // Verify storage was updated
    const { setVaultLocked, setCurrentVaultHeaderId, setCurrentVaultType } = await import('../src/shared/api/client');
    expect(setVaultLocked).toHaveBeenCalledWith(true);
    expect(setCurrentVaultHeaderId).toHaveBeenCalledWith(null);
    expect(setCurrentVaultType).toHaveBeenCalledWith(null);
  });
});

describe('INV-MEMORY-2: Auto-lock after configured timeout', () => {
  let checkAutoLock: () => Promise<void>;
  let testState: { session: any; autoLockAlarmName: string };
  let originalChrome: any;
  let originalCrypto: any;

  beforeEach(async () => {
    vi.resetModules();
    vi.clearAllMocks();
    originalChrome = global.chrome;
    originalCrypto = global.crypto;

    global.chrome = {
      runtime: {
        id: 'test-extension-id',
        getURL: vi.fn((path: string) => `chrome-extension://test-extension-id/${path}`),
        onMessage: { addListener: vi.fn() },
        sendMessage: vi.fn(),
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

    const backgroundModule = await import('../src/background/index');
    checkAutoLock = backgroundModule.__testCheckAutoLock;
    testState = backgroundModule.__testState;
  });

  afterEach(() => {
    global.chrome = originalChrome;
    global.crypto = originalCrypto;
    vi.restoreAllMocks();
  });

  it('does not lock when timeout not reached (INV-MEMORY-2)', async () => {
    vi.doMock('../src/shared/api/client', () => ({
      getAutoLockTimeout: vi.fn().mockResolvedValue(15), // 15 minutes
      getLastActivity: vi.fn().mockResolvedValue(Date.now() - 5 * 60 * 1000), // 5 minutes ago
      setVaultLocked: vi.fn().mockResolvedValue(undefined),
      setCurrentVaultHeaderId: vi.fn().mockResolvedValue(undefined),
      setCurrentVaultType: vi.fn().mockResolvedValue(undefined),
    }));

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
    vi.doMock('../src/shared/api/client', () => ({
      getAutoLockTimeout: vi.fn().mockResolvedValue(15), // 15 minutes
      getLastActivity: vi.fn().mockResolvedValue(Date.now() - 20 * 60 * 1000), // 20 minutes ago
      setVaultLocked: vi.fn().mockResolvedValue(undefined),
      setCurrentVaultHeaderId: vi.fn().mockResolvedValue(undefined),
      setCurrentVaultType: vi.fn().mockResolvedValue(undefined),
    }));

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
    vi.doMock('../src/shared/api/client', () => ({
      getAutoLockTimeout: vi.fn().mockResolvedValue(15),
      getLastActivity: vi.fn().mockResolvedValue(Date.now() - 20 * 60 * 1000),
      setVaultLocked: vi.fn().mockResolvedValue(undefined),
    }));

    testState.session = { locked: true };

    await checkAutoLock();

    const { setVaultLocked } = await import('../src/shared/api/client');
    expect(setVaultLocked).not.toHaveBeenCalled();
  });
});

describe('INV-MEMORY-3: Idle-lock after configured timeout', () => {
  let checkIdleLock: () => Promise<void>;
  let testState: { session: any; autoLockAlarmName: string };
  let originalChrome: any;
  let originalCrypto: any;

  beforeEach(async () => {
    vi.resetModules();
    vi.clearAllMocks();
    originalChrome = global.chrome;
    originalCrypto = global.crypto;

    global.chrome = {
      runtime: {
        id: 'test-extension-id',
        getURL: vi.fn((path: string) => `chrome-extension://test-extension-id/${path}`),
        onMessage: { addListener: vi.fn() },
        sendMessage: vi.fn(),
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

    const backgroundModule = await import('../src/background/index');
    checkIdleLock = backgroundModule.__testCheckIdleLock;
    testState = backgroundModule.__testState;
  });

  afterEach(() => {
    global.chrome = originalChrome;
    global.crypto = originalCrypto;
    vi.restoreAllMocks();
  });

  it('does not lock when timeout not reached (INV-MEMORY-3)', async () => {
    vi.doMock('../src/shared/api/client', () => ({
      getAutoLockTimeout: vi.fn().mockResolvedValue(15),
      getLastActivity: vi.fn().mockResolvedValue(Date.now() - 5 * 60 * 1000),
      setVaultLocked: vi.fn().mockResolvedValue(undefined),
      setCurrentVaultHeaderId: vi.fn().mockResolvedValue(undefined),
      setCurrentVaultType: vi.fn().mockResolvedValue(undefined),
    }));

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
    vi.doMock('../src/shared/api/client', () => ({
      getAutoLockTimeout: vi.fn().mockResolvedValue(15),
      getLastActivity: vi.fn().mockResolvedValue(Date.now() - 20 * 60 * 1000),
      setVaultLocked: vi.fn().mockResolvedValue(undefined),
      setCurrentVaultHeaderId: vi.fn().mockResolvedValue(undefined),
      setCurrentVaultType: vi.fn().mockResolvedValue(undefined),
    }));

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
    vi.doMock('../src/shared/api/client', () => ({
      getAutoLockTimeout: vi.fn().mockResolvedValue(15),
      getLastActivity: vi.fn().mockResolvedValue(Date.now() - 20 * 60 * 1000),
      setVaultLocked: vi.fn().mockResolvedValue(undefined),
    }));

    testState.session = { locked: true };

    await checkIdleLock();

    const { setVaultLocked } = await import('../src/shared/api/client');
    expect(setVaultLocked).not.toHaveBeenCalled();
    expect(global.chrome.runtime.sendMessage).not.toHaveBeenCalled();
  });
});