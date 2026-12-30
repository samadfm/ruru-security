// SPDX-License-Identifier: AGPL-3.0-only
// Web Worker that runs Argon2id key derivation off the main thread so 64 MiB
// vault unlock and creation never freeze the console user interface.

import { argon2id } from '@noble/hashes/argon2.js';

interface Argon2WorkerRequest {
  readonly id: number;
  readonly password: Uint8Array;
  readonly salt: Uint8Array;
  readonly t: number;
  readonly m: number;
  readonly p: number;
  readonly dkLen: number;
}

interface Argon2WorkerResponse {
  readonly id: number;
  readonly key?: Uint8Array;
  readonly error?: string;
}

self.onmessage = (event: MessageEvent<Argon2WorkerRequest>) => {
  const { id, password, salt, t, m, p, dkLen } = event.data;
  try {
    const key = argon2id(password, salt, { t, m, p, dkLen });
    const resp: Argon2WorkerResponse = { id, key };
    self.postMessage(resp, { transfer: [key.buffer] });
  } catch (err) {
    const resp: Argon2WorkerResponse = {
      id,
      error: err instanceof Error ? err.message : 'Argon2id key derivation failed.',
    };
    self.postMessage(resp);
  } finally {
    password.fill(0);
  }
};
