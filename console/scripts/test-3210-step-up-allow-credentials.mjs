// SPDX-License-Identifier: AGPL-3.0-only
// performPasskeyStepUp must forward the allow_credentials from the step-up
// begin response to the browser passkey assertion request, built from
// begin.allow_credentials. Fails if that forwarding is removed from api.ts.
import assert from 'node:assert/strict';

// Stub the browser WebAuthn globals so api.ts runs in node.
Object.defineProperty(globalThis, 'window', {
  value: { PublicKeyCredential: {}, location: { hostname: 'localhost' } },
  configurable: true,
});
Object.defineProperty(globalThis, 'PublicKeyCredential', {
  value: {},
  configurable: true,
});

let capturedPublicKey = null;
Object.defineProperty(globalThis, 'navigator', {
  value: {
    credentials: {
      get: async (options) => {
        capturedPublicKey = options && options.publicKey;
        return {
          id: new Uint8Array([1]).buffer,
          response: {
            authenticatorData: new Uint8Array([2]).buffer,
            clientDataJSON: new Uint8Array([3]).buffer,
            signature: new Uint8Array([4]).buffer,
          },
        };
      },
    },
  },
  configurable: true,
});

const beginAllowCredentials = [
  's2FsdGVkX18',
  'YWJjZGVmMTIzNA',
];
globalThis.fetch = async () => ({
  ok: true,
  status: 200,
  headers: { get: () => null },
  json: async () => ({
    stepup_id: 'stepup-1',
    challenge: 'challenge-1',
    allow_credentials: beginAllowCredentials,
  }),
});

const { performPasskeyStepUp } = await import('../src/lib/api.ts');
function base64UrlToBytes(s) {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4);
  return new Uint8Array(Buffer.from(b64, 'base64'));
}

await performPasskeyStepUp('client.user.create', { email: 'owner@example.com' });

assert.ok(capturedPublicKey, 'browser assertion request was made');
assert.ok(
  capturedPublicKey.allowCredentials,
  'allowCredentials is passed to the browser assertion request'
);
assert.equal(
  capturedPublicKey.allowCredentials.length,
  beginAllowCredentials.length,
  'one allowCredentials entry per begin.allow_credentials entry'
);

let index = 0;
for (const expected of beginAllowCredentials) {
  const entry = capturedPublicKey.allowCredentials[index];
  assert.equal(entry.type, 'public-key', 'allowCredentials entry type is public-key');
  const expectedId = base64UrlToBytes(expected);
  assert.equal(
    entry.id.byteLength,
    expectedId.byteLength,
    'allowCredentials id is built from begin.allow_credentials[' + index + ']'
  );
  let same = true;
  const actual = new Uint8Array(entry.id);
  for (let k = 0; k < expectedId.byteLength; k++) {
    if (actual[k] !== expectedId[k]) {
      same = false;
      break;
    }
  }
  assert.ok(same, 'allowCredentials id bytes match begin.allow_credentials[' + index + ']');
  index += 1;
}

console.log('test-3210-step-up-allow-credentials: PASS');
