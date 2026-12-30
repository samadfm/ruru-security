# B-017 Signed commands and policies (design note, no code yet)

Status: revision 2 after Gemini hostile review, 2026-12-03 (see Revision 2 at the end, it supersedes sections 3 to 5). Author: Claude (lead).
Inputs: docs/research/rmm-real-problems.md (R1 to R11 from Kaseya VSA 2021, ScreenConnect CVE-2024-1709, SimpleHelp, N-able N-central), docs/research/sprint2-review-gemini.md (S1 to S4), ADR-040 (MCP), ADR-041 (device side controls), ADR-043 (web filtering).

## 1. Goal and threat model

Every remote action (scan, quarantine, restore, kill process, isolate, release, policy change, script) must be impossible to forge or replay, even if the Ruru server, its database or 1 admin account is fully compromised. The RMM incidents above all share 1 root cause: the agent trusted whatever the server said. Ruru agents trust signatures, not the server.

Attackers in scope:
1. Full server compromise (code execution as the service, database write access).
2. 1 stolen admin session or 1 malicious admin.
3. Network attacker between agent and server.
4. Local non admin user on an endpoint.
5. Replay of an old valid command.

Out of scope for v1: theft of the offline release key and of 2 separate admin authenticators at once.

## 2. Envelope (S1)

Canonical JSON (RFC 8785 JCS), signed with Ed25519:

```
{
  "v": 1,
  "command_id": "uuid v4",
  "installation_id": "uuid",
  "client_id": "uuid",
  "targets": ["device uuid", ...],          // explicit list, never a wildcard
  "action": "defender.quick_scan | quarantine.restore | process.kill | net.isolate | net.release | policy.apply | script.run",
  "params": { ... },                          // action specific, schema validated on the agent
  "bundle_sha256": "hex",                     // hash over the full execution bundle (script body, policy document, file)
  "issued_at": "RFC3339",
  "not_before": "RFC3339",
  "expires_at": "RFC3339",                    // max 15 minutes for actions, 24 hours for policies
  "nonce": "128 bit random",
  "policy_version": 42,                       // policies only, monotonic per Client
  "signatures": [ { "key_id": "...", "cert": "delegation cert", "sig": "..." } ]
}
```

Agent checks, in this order, before any side effect: version, installation_id and client_id match its enrolment; its own device id is in targets; time window (with 5 minute clock skew allowance, using the server time only as a hint); command_id not in its local executed store (replay); action allowed by the local policy and by ADR-041; params schema; bundle hash matches the downloaded bundle; signature chain valid (section 3); signature count rule (section 4). Any failure: refuse, record locally, report a tamper alert.

## 3. Keys (S2)

3 tiers:

1. Release key (offline, held by the Ruru project, compiled into the agent). Signs agent binaries and the installation root bootstrap format only. Never online.
2. Installation root key. Generated at install, private key sealed with the master key and, for v1.1, optionally moved to a hardware key or Windows Hello backed key on the owner's device. Its public key is pinned in every agent's enrolment bundle. Signs only delegation certificates and the revocation list.
3. Per admin delegation keys. Each admin's signing key lives in the browser as a WebAuthn derived or non extractable WebCrypto key, unlocked by passkey step up. The root signs a short lived delegation certificate binding key_id, admin id, allowed Clients, allowed actions and an expiry (max 30 days).

The server never holds an admin signing key, so a compromised server cannot mint commands; it can only relay or drop them. Revocation list: signed by the root, versioned, fetched by agents on every check in; agents refuse delegation certs that are revoked or expired.

## 4. Approval rules (S3, S4)

1. Every command needs a fresh passkey step up from the signing admin.
2. More than 5 target devices, any script.run, net.isolate of a server role device, or any policy that lowers protection (disables real time protection, adds exclusions, opens the firewall) needs 2 signatures from 2 different admins. Enforced by the agent, not the server.
3. Rollouts above 5 devices go canary first: the agent only executes if the envelope's canary group includes it, or if a second envelope references a completed canary command_id with success reports.
4. The approval screen shows the full script or policy diff, the exact target list, the expiry and who already signed. Nothing is summarised away.

## 5. Local autonomous isolation and offline release

1. A cached, signed Client policy can tell the agent to isolate itself on a high severity detection (ransomware behaviour, credential theft) without asking the server.
2. Isolation keeps only: the Ruru server address, DNS to it, DHCP, and loopback (self preservation rule). It never blocks the Ruru channel.
3. Release paths: a signed net.release command; or a dead man timer from policy (for example 4 hours) after which the agent releases itself and alerts loudly; or an offline release code: a short code derived from a release challenge shown on the device and signed by an admin key, read out by phone, so a laptop with no network can be recovered.
4. Servers and devices tagged critical infrastructure are alert only by default.

## 6. Policy inheritance

MSP baseline, then Client policy (inherits and overrides), then device override (time bound, with reason). The agent receives 1 resolved, signed document per device with a monotonic policy_version and the provenance of every setting (baseline, client or device), so the console can show Inherited, Overridden or Exception badges. Agents refuse a lower policy_version (rollback protection). Drift repair re applies the signed document; maintenance mode is itself a signed, time boxed policy change.

## 7. Audit linkage

Every command and policy change writes audit rows keyed by command_id: created, each signature added, delivered, executed or refused per device, with result. Policy changes store a before and after diff of the resolved document. This closes B-032's diff item.

## 8. MCP (ADR-040)

MCP clients can only create pending commands. A human still signs with a passkey; MCP never receives a delegation key.

## 9. Open questions for review

1. Is a browser held, passkey unlocked WebCrypto key acceptable for delegation keys, or should v1 use the WebAuthn signature itself (with its clientDataJSON) as the command signature, which needs agent side WebAuthn verification?
2. Clock trust on agents that have been offline for weeks.
3. Root key recovery if the owner loses the installation without a backup.
4. Size and frequency of revocation list updates for 10,000 devices.

## Revision 2 after Gemini hostile review (2026-12-03)

Full review: docs/research/b017-review-gemini.md. Decisions below supersede sections 3 to 5 where they conflict.

### R2.1 Root key never on the server (accepts Gemini 1, my design flaw)
Section 3.2 is withdrawn. A server RCE unseals the master key, so a server held root would let an attacker mint delegation certs and bypass the 2 signature rule. New model:
1. Root of trust = the Owner's passkeys. Setup requires 2 independent root authenticators (for example Windows Hello plus a hardware key, or a passkey plus an offline recovery key file). The server stores only their public keys and credential ids; agents pin them from the enrolment bundle.
2. An admin's signing credential is accepted only through a delegation record signed by a root authenticator (WebAuthn assertion over the record), binding the admin's credential public key, allowed Clients, allowed actions and expiry (max 30 days).
3. A compromised server can relay or drop commands but can never create a delegation or a command.

### R2.2 Signatures are WebAuthn assertions verified by the agent (accepts answer to Q1)
No browser held WebCrypto keys. The console calls navigator.credentials.get with challenge = SHA256(JCS envelope without signatures) and userVerification required. The agent verifies in pure Go (ES256 and Ed25519): clientDataJSON type webauthn.get, challenge match, origin in the pinned installation origin set, rpIdHash match, UP and UV flags set, signCount not decreasing for that credential. The approval screen renders exactly the bytes being hashed.

### R2.3 Policy versions (accepts Gemini 2)
1. Agent keeps last_baseline_version (monotonic, never rolls back) and at most 1 active_override per device with its own override_id, target device id and expires_at, all inside the signed document. When the override expires the agent falls back locally to the stored baseline; no lower version is ever needed.
2. Dual signature is required by absolute rules on the document itself, not by a diff: any non empty exclusions, inbound firewall allows, URL allow entries, maintenance_mode true, any control below the Recommended floor, or any weakening versus the active policy.

### R2.4 Canary rollout (accepts Gemini 3)
Cohort is computed on the agent: uint16(SHA256(installation_id || device_id)[0:2]) % 100; buckets 0 to 4 canary, 5 to 24 early, 25 to 99 fleet. A stage canary envelope is refused by agents outside the canary buckets. A stage fleet envelope must embed the canary envelope hash and issued_at, and agents refuse it until 15 minutes after the canary issued_at (stricter for scripts: 60 minutes). The agent cannot verify canary success, so the soak gap plus the 2 signature rule are the real controls; the console blocks fleet signing until canary success reports arrive.

### R2.5 Offline release code (accepts Gemini 4 with a correction)
Gemini's response code Truncate80(SHA256(signature)) cannot be verified by an offline agent, because the agent never sees the signature and ECDSA signatures are not deterministic. Instead:
1. At enrolment the agent and server derive a per device offline release secret (32 bytes; server copy sealed with the master key).
2. On isolation the agent shows a random 80 bit challenge as 16 Crockford Base32 characters plus a QR code.
3. After passkey step up, the console shows the response = Base32(Truncate80(HMAC-SHA256(secret, "ruru-release-v1" || installation_id || device_id || challenge))).
4. The agent accepts it once, rotates the challenge immediately, and locks offline entry for 15 minutes after 5 wrong attempts.
Residual risk, accepted: a full server compromise can compute release codes, but someone must still type them on the isolated device, and releasing isolation is the safe direction. Every release is audited.

### R2.6 Dangerous single admin actions (accepts Gemini 5)
1. quarantine.restore needs 2 signatures (it is equivalent to an exclusion).
2. The agent hard codes a denylist for process.kill that no signature count can override: System, smss.exe, csrss.exe, wininit.exe, services.exe, lsass.exe, winlogon.exe, MsMpEng.exe, NisSrv.exe, MpDefenderCoreService.exe, ruru-agent.exe.
3. process.kill, net.isolate and quarantine.restore on devices tagged role:server or critical_infra need 2 signatures.
4. Repeated isolate and release on the same device is rate limited by the agent (max 3 isolations per device per hour without 2 signatures).

### R2.7 Clock (accepts Q2)
The agent persists last_trusted_utc from each verified mTLS check in. Actions require local_utc <= expires_at + 5 minutes and local_utc >= last_trusted_utc - 5 minutes, so rolling the clock back cannot revive an expired command. Policies are time checked only at activation; once active they persist offline until superseded, except overrides, which keep their own expiry.

### R2.8 Root recovery (accepts Q3)
2 root authenticators are mandatory at setup. If every root authenticator is lost, recovery needs physical access: ruru-server root rotate-offline on the server host plus ruru-agent rebind-root run locally as an administrator on each endpoint. A remote attacker can never swap the root.

### R2.9 Revocation (accepts Q4)
crl_version is returned in every check in response; agents fetch the signed list only when it changed. If the list is older than 7 days, agents refuse new remote commands (offline release codes still work).

### Next step
Build order once approved by the owner: R2.2 WebAuthn verification library with test vectors, then R2.1 root and delegation records, then the envelope and executed command store, then 1 safe action end to end (defender.quick_scan), then the dangerous actions with the R2.6 rules.


## Residual risk: revocation list freshness (30 Dec 2026)

The agent renews the revocation list freshness time on every check in when the server reports the same list version over the pinned mutual TLS connection and a sane server time. The 7 day window (R2.9) therefore proves that the verified server connection is alive. It does not stop a fully compromised server from freezing the list version to hide a newer revocation. Defending against that needs a root signed next_update inside the list and a periodic owner signature, which is not practical for a single owner. Tracked in the backlog. The agent fails closed (refuses all pending commands) when the server announces a newer list that cannot be fetched or verified, or reports an older list than the one held.
