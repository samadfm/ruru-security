// SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import {
  TRUST_FINGERPRINT_PLACEHOLDER,
  buildConsoleCATrustCommand,
  lanHostnameHint,
} from '../src/lib/trust.ts';

// F7: trust command must verify SHA-256 with certutil -hashfile,
// abort on mismatch, require an out-of-band pasted fingerprint (never silently
// pre-filled), and install ONLY into the current user Root store (-user -addstore).
const cmd = buildConsoleCATrustCommand('https://192.168.77.15:9443');

assert.ok(
  cmd.includes('certutil.exe -hashfile $ca SHA256'),
  `command must compute SHA-256 with certutil -hashfile: ${cmd}`
);
assert.ok(
  cmd.includes('certutil.exe -user -addstore Root $ca'),
  `command must install to current user Root store (-user -addstore): ${cmd}`
);
assert.ok(
  cmd.includes('throw "Console CA SHA-256 mismatch'),
  `command must abort on fingerprint mismatch: ${cmd}`
);
assert.ok(
  cmd.includes('Remove-Item -LiteralPath $ca -Force'),
  `command must delete mismatched certificate file on abort: ${cmd}`
);
assert.ok(
  cmd.includes(TRUST_FINGERPRINT_PLACEHOLDER),
  `command must require admin to paste verified fingerprint: ${cmd}`
);

// Must NEVER contain -addstore without -user immediately before it.
const addstoreMatches = [...cmd.matchAll(/(-user\s+)?-addstore/gi)];
assert.ok(addstoreMatches.length >= 1, 'expected at least one -addstore invocation');
for (const m of addstoreMatches) {
  assert.ok(
    Boolean(m[1]),
    `SECURITY VIOLATION: found -addstore without -user in trust command: ${cmd}`
  );
}

// Must never silently embed a 64-hex SHA-256 fingerprint from the untrusted page.
assert.ok(
  !/[0-9a-f]{64}/i.test(cmd),
  `SECURITY VIOLATION: command must not pre-fill a SHA-256 fingerprint: ${cmd}`
);

// F8: lanHostnameHint must return null when console_rp_id is missing or localhost
// (never invent a placeholder like your-server.local).
assert.equal(lanHostnameHint(undefined, '9443'), null);
assert.equal(lanHostnameHint('', '9443'), null);
assert.equal(lanHostnameHint('localhost', '9443'), null);
assert.equal(lanHostnameHint('LOCALHOST', '9443'), null);
assert.equal(lanHostnameHint('ruru-srv', '9443'), 'https://ruru-srv.local:9443');
assert.equal(lanHostnameHint('ruru-srv.lan', '443'), 'https://ruru-srv.lan');

console.log('Console CA trust command (F7) and LAN hostname hint (F8) verified.');
