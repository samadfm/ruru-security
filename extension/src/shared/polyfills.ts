// Polyfills for Node.js built-ins in browser environment

// crypto.getRandomValues polyfill
if (typeof globalThis.crypto === 'undefined') {
  globalThis.crypto = {} as Crypto;
}

if (typeof globalThis.crypto.getRandomValues === 'undefined') {
  globalThis.crypto.getRandomValues = <T extends ArrayBufferView>(array: T): T => {
    const arr = new Uint8Array(array.buffer, array.byteOffset, array.byteLength);
    for (let i = 0; i < arr.length; i++) {
      arr[i] = Math.floor(Math.random() * 256);
    }
    return array;
  };
}

// crypto.randomUUID polyfill
if (typeof globalThis.crypto.randomUUID === 'undefined') {
  globalThis.crypto.randomUUID = (): `${string}-${string}-${string}-${string}-${string}` => {
    return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => {
      const r = (Math.random() * 16) | 0;
      const v = c === 'x' ? r : (r & 0x3) | 0x8;
      return v.toString(16);
    }) as `${string}-${string}-${string}-${string}-${string}`;
  };
}

// process polyfill
if (typeof globalThis.process === 'undefined') {
  globalThis.process = {
    env: { NODE_ENV: 'production' },
    version: '',
    nextTick: (fn: () => void) => setTimeout(fn, 0),
    hrtime: () => [0, 0],
    platform: 'browser',
  } as any;
}

// Buffer polyfill (minimal)
if (typeof globalThis.Buffer === 'undefined') {
  globalThis.Buffer = {
    from: (data: any, _encoding?: string) => {
      if (typeof data === 'string') {
        const encoder = new TextEncoder();
        return encoder.encode(data);
      }
      return new Uint8Array(data);
    },
    alloc: (size: number) => new Uint8Array(size),
    concat: (arrays: Uint8Array[]) => {
      const totalLength = arrays.reduce((sum, arr) => sum + arr.length, 0);
      const result = new Uint8Array(totalLength);
      let offset = 0;
      for (const arr of arrays) {
        result.set(arr, offset);
        offset += arr.length;
      }
      return result;
    },
  } as any;
}

// global polyfill
if (typeof globalThis.global === 'undefined') {
  globalThis.global = globalThis;
}

// TextEncoder/TextDecoder (already available in modern browsers)
if (typeof globalThis.TextEncoder === 'undefined') {
  class TextEncoderPolyfill {
    encode(str: string): Uint8Array {
      const result = new Uint8Array(str.length * 3);
      let len = 0;
      for (let i = 0; i < str.length; i++) {
        const code = str.charCodeAt(i);
        if (code < 0x80) {
          result[len++] = code;
        } else if (code < 0x800) {
          result[len++] = 0xc0 | (code >> 6);
          result[len++] = 0x80 | (code & 0x3f);
        } else if (code < 0xd800 || code >= 0xe000) {
          result[len++] = 0xe0 | (code >> 12);
          result[len++] = 0x80 | ((code >> 6) & 0x3f);
          result[len++] = 0x80 | (code & 0x3f);
        } else {
          // Surrogate pair
          i++;
          const code2 = str.charCodeAt(i);
          const combined = 0x10000 + ((code & 0x3ff) << 10) + (code2 & 0x3ff);
          result[len++] = 0xf0 | (combined >> 18);
          result[len++] = 0x80 | ((combined >> 12) & 0x3f);
          result[len++] = 0x80 | ((combined >> 6) & 0x3f);
          result[len++] = 0x80 | (combined & 0x3f);
        }
      }
      return result.subarray(0, len);
    }
  }
  globalThis.TextEncoder = TextEncoderPolyfill as typeof TextEncoder;
}

if (typeof globalThis.TextDecoder === 'undefined') {
  class TextDecoderPolyfill {
    decode(bytes: Uint8Array): string {
      return String.fromCharCode(...bytes);
    }
  }
  globalThis.TextDecoder = TextDecoderPolyfill as typeof TextDecoder;
}

// atob/btoa polyfill
if (typeof globalThis.atob === 'undefined') {
  globalThis.atob = (str: string) => {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=';
    let output = '';
    let buffer = 0;
    let bits = 0;
    for (let i = 0; i < str.length; i++) {
      const char = str.charAt(i);
      if (char === '=') break;
      const idx = chars.indexOf(char);
      if (idx === -1) continue;
      buffer = (buffer << 6) | idx;
      bits += 6;
      if (bits >= 8) {
        output += String.fromCharCode((buffer >> (bits - 8)) & 0xff);
        bits -= 8;
      }
    }
    return output;
  };
}

if (typeof globalThis.btoa === 'undefined') {
  globalThis.btoa = (str: string) => {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    let output = '';
    for (let i = 0; i < str.length; i += 3) {
      const b1 = str.charCodeAt(i);
      const b2 = str.charCodeAt(i + 1);
      const b3 = str.charCodeAt(i + 2);
      const buffer = (b1 << 16) | ((b2 || 0) << 8) | (b3 || 0);
      output += chars[(buffer >> 18) & 0x3f];
      output += chars[(buffer >> 12) & 0x3f];
      output += chars[(buffer >> 6) & 0x3f] || '=';
      output += chars[buffer & 0x3f] || '=';
    }
    return output;
  };
}
