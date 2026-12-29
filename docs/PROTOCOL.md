# Ruru Agent and Server Protocol v0.2

Owner: Claude. Task: T-031. Status: v0.2 after Antigravity attacker review MSG-0047 part B. Implements ADR-021 and ADR-024. Reuses the command table and validation from `internal/ipc` (`docs/IPC.md`).

## 1. Principles

1. The agent always connects out. It never listens on any network port.
2. Every connection after enrollment uses mutual TLS 1.3 with the device's own certificate.
3. Transport security (TLS) and authority (signatures) are separate: a stolen TLS session, or even a fully compromised Ruru Server process, cannot issue privileged commands on its own.
4. Signatures are verified on raw bytes **before** any JSON parsing.
5. Every message has a strict, versioned JSON schema with the same decoding rules as `docs/IPC.md` section 2.
6. The agent keeps working with its last good policy if the Server is unreachable for any length of time.
7. Transport uses only the Go standard library (`crypto/tls`, `net/http` with HTTP/2).

## 2. Keys

| Key | Held by | Signs or proves | Lifetime |
|---|---|---|---|
| Root key | Offline, hardware token, 2 of 3 holders (same model as TUF root, `docs/UPDATES.md`) | Key ring manifests only | 5 years, ceremony to rotate |
| Policy key ring | Signing helper | Policy envelopes (`ruru-policy-v1`) | 1 year per key, overlapping |
| Command key ring | Signing helper | Command envelopes (`ruru-cmd-v1`) | 1 year per key, overlapping |
| Discovery key | Signing helper | Server address records (`ruru-dns-v1`) | 1 year |
| Server CA | Server, encrypted at rest, ideally hardware token | Server TLS certificate and device certificates | 10 years |
| Server TLS certificate | Server | TLS server identity | 1 year, auto renewed |
| Device identity key | Agent only (TPM where available, else DPAPI, keychain or root only file) | mutual TLS, renewal requests (`ruru-renew-v1`), approval polling | Lifetime of install |
| Device certificate | Agent | mutual TLS client certificate; subject is the device id, tenant id in a SAN URI | 1 year, renewed at half life |
| Queue data key | Agent only, random 32 bytes sealed with DPAPI machine scope plus entropy, TPM seal, keychain or root only file | Encrypts the offline queue | Rotated on agent reinstall |

Each purpose has its own key pair; no key is used for 2 purposes.

The **signing helper** is a separate service with its own operating system account and no network listener except a local socket to the Server. It holds the policy, command and discovery keys (or talks to a hardware token) and enforces approval rules itself (section 7.2). A compromised Server process can ask it to sign, but cannot make it sign a Tier 2 command without valid approvals.

### 2a. Signed envelope

Every signed object travels as:

```json
{ "payload_b64": "<base64url of the exact payload bytes>", "sig": { "kid": "cmd-2026-1", "alg": "ed25519", "value": "<base64url>" } }
```

* The signature is computed over `domain_prefix || 0x0A || payload_bytes`, where `domain_prefix` is 1 of `ruru-policy-v1`, `ruru-cmd-v1`, `ruru-dns-v1`, `ruru-renew-v1`, `ruru-licence-v1`. A signature for 1 purpose can never verify for another.
* The verifier looks up `kid` in its key ring, checks the key is valid for that purpose and time, verifies the signature over the raw bytes, and only then decodes `payload_bytes` with the strict JSON decoder.
* No canonical JSON is needed, because the exact signed bytes are transported.

### 2b. Key ring and rotation

* The agent stores a **key ring manifest**: a list of keys with `kid`, purpose, `not_before`, `not_after`, signed by the root key, with a monotonic `version`.
* Rotation is 2 phase: a new manifest adds the next key while the current key stays valid (overlap of at least 90 days); later a manifest removes the old key. Devices that were offline for weeks still accept the next key because it is authorised by the root key, not by the old online key.
* A stolen online key cannot rotate the fleet to an attacker key, because only the offline root key can change the key ring. Emergency revocation is a root signed manifest that removes the stolen key immediately.

## 3. Enrollment

```
Agent                                            Server
  | TLS 1.3 to https://<server>/v1/enroll           |
  | verify Server cert chains to the PINNED CA ONLY |
  | (never the operating system root store) and     |
  | the hostname matches the certificate SAN        |
  | POST /v1/enroll { token, csr, facts } -------->  |
  |                                                  | validate token and CSR
  |  <---- 201 { device_id, cert, ca_chain,          |
  |              key_ring_manifest, server_urls }    |
  |  or    202 { pending_id, poll_after }            |
```

* The installer contains only: Server URL list, Server CA fingerprint (SHA-256), enrollment token, and the root public key. No private keys.
* `token`: 32 random bytes, stored on the Server only as a hash; expiry default 7 days; maximum uses; revocable.
* `csr`: PKCS#10 for an ECDSA P-256 key, signed by the device key. The Server ignores any subject or extensions in the CSR and writes its own.
* `facts`: untrusted display data (hostname, OS, version, architecture, agent version, serial, TPM present).
* **Pending approval:** the Server returns a single use `pending_id`. The agent polls `POST /v1/enroll/pending` with `pending_id` plus a fresh signature by the CSR's private key over a Server nonce (proof of possession). Only the device that created that CSR can collect the certificate.
* **Abuse limits:** failed attempts are counted per source IP and per malformed CSR pattern, never against a valid token, so a broken script cannot lock out a 50 device rollout. 10 attempts per minute per IP; repeated malformed CSRs raise an alert.

## 4. Session channel

* Endpoint: `https://<server>/v1/agent/stream`, HTTP/2, mutual TLS 1.3 only; the agent pins the Server CA as in section 3.
* The Server maps the client certificate to `device_id` and `tenant_id`. Revocation is checked at connect and again every 60 seconds; revoking a device closes its open streams immediately.
* 1 long lived bidirectional stream carries newline delimited JSON frames (each at most 1 MiB, IPC decoding rules).
* HTTP/2 PING every 30 seconds; reconnect backoff from 1 second doubling to 5 minutes, with 20 percent jitter.
* Event batches go over separate `POST /v1/agent/events` requests on the same connection pool.

### 4.1 Frame envelope

```json
{ "v": 1, "type": "heartbeat", "id": "<uuid v7>", "ts": "2026-12-01T05:00:00Z", "body": { } }
```

| Type | Direction | Body |
|---|---|---|
| `hello` | Agent to Server | agent version, policy version held, last command sequence executed, key ring version, queue depth, monotonic uptime |
| `hello_ack` | Server to Agent | Server time, minimum next policy version and command sequence |
| `heartbeat` | Agent to Server | health summary, resource use |
| `policy` | Server to Agent | signed envelope (section 6) |
| `command` | Server to Agent | signed envelope (section 7) |
| `key_ring` | Server to Agent | root signed key ring manifest |
| `command_result`, `inventory`, `posture`, `alert` | Agent to Server | as named |
| `ack` | Both | id of the acknowledged frame |

Delivery is at least once. Receivers deduplicate by frame `id`; the Server keeps seen ids for 7 days, the agent for executed command ids permanently (bounded by sequence numbers).

## 5. Events and offline queue

* Events, alerts, command results and audit records go first to a disk backed queue (SQLite in `%ProgramData%\Ruru\queue`), encrypted with the queue data key (not the device identity key, which may be non exportable in a TPM).
* Upload batches: at most 1000 events, at most 1 MiB compressed and 4 MiB after decompression; the Server enforces both limits while reading (bounded reader) and rejects anything larger.
* The Server acknowledges each batch by sequence number; the agent deletes only acknowledged batches; the Server deduplicates by event id.
* Queue limit default 500 MB; raw telemetry is dropped oldest first under pressure, but alerts, command results and audit records have reserved space and are never dropped.
* Server side storage: `COPY` batch inserts into daily partitions with row level security on every partition (ADR-024).

## 6. Policies

Payload (inside the signed envelope, prefix `ruru-policy-v1`):

```json
{ "policy_id": "...", "tenant_id": "...", "device_id": "...", "version": 42, "issued_at": "...", "effective": { "antivirus": {}, "usb": {}, "web": {}, "firewall": {}, "patching": {}, "edr": {}, "posture": {}, "data": {} } }
```

* The Server sends the effective policy per device (inheritance resolved on the Server).
* The agent rejects it unless: the signature verifies under a valid policy key, `tenant_id` and `device_id` are its own, and `version` is greater than the version it holds.
* **Backup restore safety:** the agent reports `policy_version_held` and `last_command_seq` in `hello`. The Server always issues new numbers above the maximum of its own counter and every value reported by agents, so restoring an older database never produces numbers the fleet would reject as replays.
* Apply atomically, report compliance per section, re apply on local drift.

## 7. Commands

### 7.1 Payload

Inside the signed envelope, prefix `ruru-cmd-v1`:

```json
{ "command_id": "...", "tenant_id": "...", "device_id": "...", "seq": 1187, "cmd": "guard.isolate_enable", "args": { "confirm": true }, "issued_by": "<admin id>", "approvals": [ { "admin_id": "...", "webauthn_assertion": "..." } ], "issued_at": "...", "expires_at": "..." }
```

### 7.2 Approvals are enforced by the signing helper

For Tier 2 commands (and any command the tenant policy marks as needing approval) the signing helper itself, not the Server:

1. Recomputes the hash of the command payload.
2. Verifies each approval is a WebAuthn assertion from a registered hardware passkey of a distinct admin, made over that exact hash, within the last 15 minutes.
3. Checks that the required number of distinct approvers is met and that `issued_by` is not counted as an approver.
4. Only then signs.

A compromised Server can therefore not invent approvals.

### 7.3 Agent checks, in order

1. Envelope signature valid under a command key from the root signed key ring.
2. `tenant_id` and `device_id` equal its own.
3. `seq` greater than the last executed sequence (stored on disk).
4. Time: `expires_at` not passed, judged against a trusted clock: the agent records the last Server time from `hello_ack` together with its local monotonic clock, and uses whichever is later, so turning the PC clock back cannot revive an expired command.
5. `cmd` exists in the `internal/ipc` table and `args` pass the same validation as local IPC.
6. For Tier 2: `approvals` present, all admin ids non empty and distinct, and `issued_by` not among them (defence in depth; the signing helper already enforced the real rule).

Commands that do not exist in the IPC table (remote shell, run script, download and run) cannot be expressed.

## 8. Agent updates

* Update metadata and binaries through TUF, with the Ruru Server as mirror; rings Test, Early, Everyone.
* **Watchdog:** after installing a new agent version the updater checks **local health** within 5 minutes: process running, internal self test passed, policy loaded, posture evaluation completed. Local health failure means immediate rollback.
* Server reachability is judged separately: if local health is good but the Server is unreachable (internet or Server outage), the new version is kept and the update is reported once the Server is reachable again. This avoids update and rollback loops during outages.
* A version that failed local health is recorded as a tombstone and never retried until a newer version is offered.

## 9. Certificate renewal and recovery

* **Normal renewal:** at half life the agent sends a new CSR over the existing mutual TLS channel (`POST /v1/agent/renew`).
* **Expired certificate (offline device), 2 step challenge:**
  1. `POST /v1/agent/renew-expired/challenge` with `device_id` returns a single use 32 byte nonce valid 60 seconds, bound to that device id.
  2. `POST /v1/agent/renew-expired` with the expired certificate, a new CSR and a signature by the device identity key over `ruru-renew-v1 || nonce || hash(csr)`.
  The Server checks the device is not revoked, the expiry is within the 90 day grace period, and the nonce is unused; it then issues the new certificate and revokes the old serial. Both steps are rate limited per device and per IP.
* **Server moved:** admins publish a new address record as a signed envelope (prefix `ruru-dns-v1`) in a DNS TXT record under a domain chosen at enrollment. The payload has `tenant_id`, a monotonic `version` greater than the last accepted, `expires_at`, and a list of `https` URLs only. The agent still requires the new Server's certificate to chain to the pinned CA.

## 10. Errors

Error codes reuse `docs/IPC.md` section 6, plus:

| Code | Meaning |
|---|---|
| `E_TOKEN_INVALID` | Enrollment token unknown, expired, revoked or used up |
| `E_PENDING_APPROVAL` | Enrollment waiting for an admin |
| `E_POP_FAILED` | Proof of possession failed during pending polling or renewal |
| `E_DEVICE_REVOKED` | Device revoked |
| `E_SIGNATURE` | Envelope signature or key check failed (agent reports a critical alert) |
| `E_REPLAY` | Version, sequence, nonce or frame id already used |
| `E_EXPIRED` | Command or nonce past its expiry |
| `E_APPROVAL` | Approvals missing or invalid (signing helper or agent) |

## 11. Required tests

* Envelope: wrong domain prefix, wrong kid, expired key, key from another purpose, tampered payload bytes, oversized payload; verification always happens before parsing (test with a payload that is invalid JSON but correctly signed, and the reverse).
* Key ring: rotation with an offline device across the overlap, emergency removal, attempt to rotate with an online key only.
* Enrollment: expired, reused, revoked and wrong tenant tokens; forged CSR subject; pending collection by a different device; malformed CSR floods.
* Policy and command: every check in sections 6 and 7.3 has a failing test; backup restore with lower counters; clock set backwards.
* Signing helper: approval by the issuer, duplicate approver, stale assertion, assertion over a different hash.
* Uploads: gzip bomb, duplicate batches.
* Fuzzing of every frame and envelope decoder.
* Lab: 3 day offline laptop; failing update with rollback; update during a Server outage (no loop); Server move with a signed TXT record; revocation closes a live stream within 60 seconds.
