import { vi } from 'vitest';

Object.defineProperty(global, 'chrome', {
  value: {
    runtime: {
      sendMessage: vi.fn(),
      onMessage: { addListener: vi.fn() },
      onInstalled: { addListener: vi.fn() },
      onStartup: { addListener: vi.fn() },
      getManifest: vi.fn(() => ({ version: '0.1.0' })),
      openOptionsPage: vi.fn()
    },
    storage: {
      local: {
        get: vi.fn(),
        set: vi.fn(),
        remove: vi.fn(),
        clear: vi.fn()
      }
    },
    alarms: {
      create: vi.fn(),
      onAlarm: { addListener: vi.fn() }
    },
    identity: {
      launchWebAuthFlow: vi.fn()
    },
    permissions: {
      request: vi.fn()
    },
    tabs: {
      query: vi.fn()
    },
    scripting: {
      executeScript: vi.fn()
    }
  },
  writable: true
});

Object.defineProperty(global, 'crypto', {
  value: {
    randomUUID: () => 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => {
      const r = Math.random() * 16 | 0;
      const v = c === 'x' ? r : (r & 0x3 | 0x8);
      return v.toString(16);
    }),
    getRandomValues: (arr: Uint8Array) => {
      for (let i = 0; i < arr.length; i++) {
        arr[i] = Math.floor(Math.random() * 256);
      }
      return arr;
    },
    subtle: {}
  },
  writable: true
});

Object.defineProperty(global, 'navigator', {
  value: {
    clipboard: {
      writeText: vi.fn(),
      readText: vi.fn()
    }
  },
  writable: true
});

Object.defineProperty(global, 'window', {
  value: {
    location: { hostname: 'example.com', origin: 'https://example.com', href: 'https://example.com/login' },
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
    postMessage: vi.fn(),
    crypto: global.crypto
  },
  writable: true
});

Object.defineProperty(global, 'document', {
  value: {
    querySelectorAll: vi.fn(() => []),
    querySelector: vi.fn(),
    getElementById: vi.fn(),
    createElement: vi.fn(() => ({
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      appendChild: vi.fn(),
      remove: vi.fn(),
      style: {},
      classList: { add: vi.fn(), remove: vi.fn(), contains: vi.fn() },
      dataset: {},
      value: '',
      dispatchEvent: vi.fn()
    })),
    body: {
      appendChild: vi.fn(),
      addEventListener: vi.fn()
    },
    head: {
      appendChild: vi.fn()
    },
    readyState: 'complete',
    addEventListener: vi.fn(),
    visibilityState: 'visible'
  },
  writable: true
});

const mockSodium = {
  ready: Promise.resolve(),
  randombytes_buf: (len: number) => new Uint8Array(len).fill(1),
  crypto_pwhash_argon2id: (keylen: number, input: Uint8Array, salt: Uint8Array, time: number, memory: number, threads: number, alg: number) => new Uint8Array(keylen).fill(2),
  crypto_pwhash: (keylen: number, input: Uint8Array, salt: Uint8Array, time: number, memory: number, alg: number, outputFormat: string) => new Uint8Array(keylen).fill(2),
  crypto_generichash: (outlen: number, input: Uint8Array, key?: Uint8Array) => new Uint8Array(outlen).fill(5),
  crypto_aead_xchacha20poly1305_ietf_encrypt: (plaintext: Uint8Array, ad: Uint8Array | null, nsec: any, nonce: Uint8Array, key: Uint8Array) => {
    const result = new Uint8Array(plaintext.length + 16);
    result.set(plaintext);
    result.fill(3, plaintext.length);
    return result;
  },
  crypto_aead_xchacha20poly1305_ietf_decrypt: (ad: Uint8Array | null, ciphertext: Uint8Array, nsec: any, nonce: Uint8Array, key: Uint8Array) => {
    if (ciphertext.length < 16) throw new Error('Ciphertext too short');
    const result = new Uint8Array(ciphertext.length - 16);
    result.set(ciphertext.slice(0, -16));
    return result;
  },
  crypto_pwhash_ALG_ARGON2ID13: 1,
  crypto_pwhash_SALTBYTES: 16,
};

vi.mock('libsodium-wrappers-sumo', () => ({
  default: mockSodium,
  ...mockSodium
}));