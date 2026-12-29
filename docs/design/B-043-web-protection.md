# B-043 Web protection (malicious link blocking) implementation plan

Status: revision 2, 2026-12-03, after Gemini hostile review (see Revision 2 at the end, it overrides earlier sections where they differ). Author: Claude (lead). Builder: Antigravity from 8 Dec.
Inputs: owner request 2026-12-03, ADR-041 (device side controls), ADR-043 (DNS filtering v1), ADR-044 (Ruru Security Home), B-017 (signed commands), B-031 (detections table), B-036 (web filtering console), B-037 (branding), docs/research/url-filtering-gemini.md.

## 1. Goal

Stop users opening known malicious, phishing and scam sites in any browser, on Business (MSP) and Home devices, without breaking the internet when Ruru itself fails.

Edition rules (owner decision):
1. Business and MSP: the user cannot allow a blocked site. The toast offers Request access. Only an admin in the console can allow, per device or per Client.
2. Home: the user is the owner. The toast offers Allow this site, confirmed with Windows Hello or the Windows PIN, optionally time limited, recorded in the local and cloud audit.
3. The same open source agent serves both. The server decides which flow applies through 1 policy flag (allow_local_exceptions), which the server only ever sets for Home tenants. ADR-041 stays true for MSP tenants.

Out of scope for this plan: TLS interception, full URL path blocking (needs the browser extension), content categories (B-036 handles those on top of the same engine).

## 2. What the user sees

1. A blocked site does not load. Within 2 s the tray shows a toast: the domain, the reason in plain words (Phishing site, Malware download site, Blocked by your IT company), and the logo of the Client when B-037 is done.
2. Business toast buttons: Request access, Dismiss. Request access opens a small tray dialog with an optional reason (max 200 characters) and sends the request. The user later gets a toast when it is approved or declined.
3. Home toast buttons: Allow this site, Dismiss. Allow opens a dialog with 3 choices: 1 hour, 24 hours, always. Then Windows Hello. A warning line is shown when the reason is malware or phishing.
4. Agent app (tray window) gets a Web protection page: status (On, Audit only, Off, Conflict), last 20 blocks, and for Home the exceptions list with Remove buttons.
5. Console, Client view: Policies, Web protection card with mode (Off, Audit, Block), threat feed toggles, block list, allow list.
6. Console, device view: Web protection tab with layer status, recent blocks and a 1 click Allow on this device on any block event.
7. Console, new Requests inbox (per Client and MSP wide): pending access requests with device, user, domain, reason, feed source, and Approve for device, Approve for Client, Decline, each with a duration.

## 3. Protection layers

### Layer 1: Microsoft Defender SmartScreen and Network Protection (Phase 1)
1. Network Protection in block mode through the Defender preference interface (MSFT_MpPreference EnableNetworkProtection). Covers every process, uses Microsoft threat intelligence, needs no MDE licence. Custom indicators still need MDE, so our own lists go to Layer 2.
2. SmartScreen for Windows and Edge through the documented policy keys. Business also sets the Edge policy that prevents users bypassing SmartScreen warnings. Home leaves the bypass to the user, as Sam wants.
3. Chrome Safe Browsing kept at standard or enhanced through the Chrome policy key. Firefox left at its default.
4. The agent reads the state back every policy cycle and reports drift (someone turned it off) to the console as a posture finding, and turns it back on when policy says Block.
5. Block events come from the Defender Operational log (Network Protection block and audit events) through the existing wevtapi reader in internal/shield, and are stored in device_detections with kind web.
6. Exact WMI property values, registry paths and event ids must be checked against Microsoft Learn and on a real Windows 10 22H2 and Windows 11 24H2 VM before code. Not from memory, not from chat.
7. Limits to state honestly in the docs: Network Protection needs Defender as the active antivirus with real time and cloud protection on; it does nothing on PCs running another antivirus.

### Layer 2: Ruru DNS filter (ADR-043, Phases 3 and 4)
1. Resolver inside the agent on 127.0.53.1, NRPT catch all rule written through the DnsPolicyConfig registry key, forwarding to the adapter DNS servers.
2. WFP filters: port 53 allowed only to 127.0.53.1 and the current adapter DNS servers; TCP and UDP 853 blocked. OS DoH and browser DoH turned off by policy (Dnscache, Chrome, Edge, Brave, Firefox).
3. Lookup order: device allow, Client allow, Home user exceptions, device block, Client block, threat feeds. Allow always wins over feeds. A blocked name returns 0.0.0.0 and :: with a short TTL (not NXDOMAIN, so browsers do not retry other resolvers), and the agent emits a block event.
4. Data structure: reversed label trie behind atomic.Pointer, rebuilt off the hot path, swapped in 1 step. Cap 50,000 domains across all feeds (compact sorted array of hashed names if the trie is too big); memory increase under 5 MB so the agent stays inside the 30 MB idle budget. Measure on the real feed before choosing the structure.
5. Captive portals: when Windows reports a captive portal, feed blocks pause until the portal clears; explicit block lists stay on.
6. Coexistence: if another product owns NRPT or port 53 (Umbrella, Zscaler, WARP, AdGuard, NextDNS client), Ruru does not fight it and reports Conflict. Tailscale MagicDNS is kept working.
7. Fail open: a small watchdog removes the NRPT rule and the WFP filters within 2.5 s of the agent dying; the NRPT rule carries a lease time; the service removes stale rules at boot before anything else. Agent and watchdog supervise each other.

### Layer 3: browser extension (later, not in this plan)
Store listed Chrome and Edge extension for full URL blocking and a proper in page block notice. Starts only after the store listings exist (ADR-043).

## 4. Threat feeds
1. Candidates: URLhaus domain list (abuse.ch), a phishing domain feed, and an optional newly registered domains list. Each one needs a written licence check that allows commercial use in a paid product before it ships. A feed that fails the check is dropped, not worked around.
2. The server downloads feeds, validates them (syntax, size cap, no wildcards on public suffixes, never block the Ruru server, Microsoft update hosts or the Client allow list), signs the bundle and publishes a versioned snapshot. Agents pull deltas. Agents never fetch feeds from third parties directly.
3. Safety net: a release time allowlist of critical domains (Windows Update, Defender updates, the Ruru server, certificate revocation hosts) that no feed can block.
4. A feed update that would block more than 2 percent of the last 7 days of observed lookups is held for admin review (stops a bad feed taking out a whole Client).

## 5. Data model (server)
1. Migration 0011 web_policies: tenant_id, client_id, scope (client or device), device_id nullable, mode (off, audit, block), feeds jsonb, block_list and allow_list (text arrays, normalised lower case punycode, max 5,000 entries each), allow_local_exceptions boolean, version bigint, updated_by, updated_at. FORCE RLS, ruru_tenant_isolation policy, composite FKs as in 0010.
2. Migration 0012 web_access_requests: id, tenant_id, client_id, device_id, requester (Windows user name, sanitised), domain, reason, source (feed or list), status (pending, approved, declined, expired), decided_by, scope, expires_at, created_at. Dedupe key on device, domain and pending status. FORCE RLS.
3. Block events reuse device_detections (0010) with kind web, domain in resource_path, feed or list name in threat_name. Same 365 day retention.
4. A database CHECK plus a store level guard: allow_local_exceptions can only be true when the tenant type is home. Unit test and migration test on the disposable DB.
5. Every write goes through registerAuthed, so withAudit records it automatically. New audit actions: web.policy.update, web.request.create, web.request.approve, web.request.decline, web.exception.add, web.exception.remove.

## 6. API
1. GET and PUT /api/v1/clients/{clientID}/web-policy; GET and PUT /api/v1/devices/{deviceID}/web-policy. PUT needs msp_admin or client admin, sends If-Match on version.
2. GET /api/v1/web-requests and /api/v1/clients/{clientID}/web-requests (paged, filters). POST /api/v1/web-requests/{id}/approve and /decline with scope and duration.
3. Agent side: POST /api/v1/agent/web-requests (mTLS agent identity, rate limit 5 per device per hour and 20 per Client per hour, max 3 pending per device), agent block events ride the existing report upload.
4. Home exceptions: POST /api/v1/agent/web-exceptions, accepted only when the device policy has allow_local_exceptions and the request carries a valid Windows Hello signature (section 7).
5. Policy reaches the agent as a signed policy (B-017). Until B-017 ships, Layer 2 stays in Audit mode only. This is a hard rule: no remote enforcement without signatures.

## 7. Home allow flow security
Threat: malware running as the user calls the agent pipe and adds an exception for its own command and control domain.
Design:
1. On Home enrolment the tray creates a Windows Hello key credential (KeyCredentialManager, TPM backed where present). The agent stores its public key.
2. To allow a site the tray asks the agent for a nonce, then signs (nonce, domain, duration, device id) with the Hello key. Signing forces the Hello prompt, which malware cannot pass silently.
3. The agent checks the signature, the nonce (single use, 60 s), and the domain normalisation, then adds the exception, logs it locally and reports it to the cloud.
4. Limits: max 50 active exceptions, max 10 new ones per day, no wildcard on public suffixes, Always needs a second confirmation for malware and phishing reasons.
5. Fallback when Hello is not set up: the Windows credential prompt for the signed in user, with the same nonce rule. Open question for review: is this fallback strong enough.

## 8. Business request flow security
1. The pipe command web.request is Tier 1 (any user may ask), never changes policy on the device.
2. Requests are rate limited on the agent and on the server, the reason text is sanitised (control and format characters stripped, length capped) and rendered as text, never HTML, in the console.
3. Approval becomes a policy change, so it travels the signed policy path and is audited.

## 9. Agent code layout
1. internal/webguard: policy.go (types, normalisation, punycode), trie.go, resolver.go (use miekg/dns only if it passes the dependency vetting in THIRD_PARTY.md, otherwise a small own parser with fuzz tests), events.go, captive_windows.go, nrpt_windows.go, wfp_windows.go, conflict_windows.go, plus _other.go stubs.
2. internal/shield: Network Protection and SmartScreen state read and set, Defender web block events.
3. cmd/ruru-watchdog: tiny separate service, no network, only removes Ruru NRPT and WFP state when the agent heartbeat stops.
4. internal/ipc: web.status, web.request (Tier 1), web.allow (Home only, signature required), web.exceptions.list and remove (Home only, signature required).
5. cmd/ruru-tray: toast with buttons, request dialog, allow dialog with Hello, Web protection page.
6. Budgets: idle memory increase under 5 MB with full feeds, total idle still under the 30 MB agent budget, DNS added latency under 2 ms on cache hit and under 5 ms p95 on miss, no CPU spikes on feed swap.

## 10. Linux (later, keep in view)
1. systemd-resolved: a drop in with DNS=127.0.53.1 and Domains=~. so all names go to the Ruru resolver; nftables limits port 53 and 853.
2. Same watchdog and lease idea through a systemd unit with ExecStopPost cleanup.
3. Home edition is Windows only at first.

## 11. Tests and release gate
1. Unit: normalisation (IDN, trailing dots, case, punycode tricks), trie, lookup order, rate limits, signature and nonce checks, RLS tests for 0011 and 0012, audit coverage test already enforces audit on new routes.
2. Fuzz: DNS message parser and domain normaliser, 10 minutes each in CI nightly.
3. Kill test on Windows 10 22H2 and Windows 11 24H2 VMs (from ADR-043 with Claude corrections): A agent killed, DNS back within 2.5 s; B agent and watchdog killed, DNS back after reboot cleanup; C reboot with agent disabled, DNS works. Use publicly resolvable test domains only.
4. Bypass tests: DoH in Chrome, Edge, Firefox; nslookup to 8.8.8.8; DoT to port 853; VPN client connected; captive portal simulation.
5. Load: 500 lookups per second for 10 minutes, memory and CPU inside budget.
6. Packaging scripts run under Windows PowerShell 5.1, full scripts/ci.ps1 green, migration test on the disposable DB.
7. Default per Client mode stays Off until all of the above pass and Sam signs off.

## 12. Build order (small commits, Claude reviews each diff)
Phase 0, Claude, 3 to 7 Dec:
1. Gemini hostile review of this plan, revision 2.
2. Verify every Microsoft value in section 3 on Microsoft Learn and write them into docs/research/web-protection-microsoft-values.md.
3. Feed licence checks, written into docs/research/web-feeds-licences.md.
Phase 1, Antigravity, Layer 1 (about 2 days):
1. shield: read and set Network Protection and SmartScreen state, posture findings for drift.
2. Defender web block events into device_detections kind web; tray toast for blocks.
3. Console device tab shows Layer 1 state and blocks.
Phase 2, Antigravity, server and console (about 3 days):
1. Migrations 0011 and 0012 with RLS tests on the disposable DB.
2. API routes from section 6 with audit actions.
3. Console: Client Web protection card, device tab, Requests inbox.
Phase 3, Antigravity, DNS filter in Audit mode (about 4 days):
1. internal/webguard trie, resolver, normaliser with fuzz tests.
2. NRPT, WFP, conflict detection, captive portal handling, watchdog service.
3. Kill test harness script and VM runbook.
Phase 4, after B-017 signed policies, Block mode (about 2 days):
1. Signed policy delivery, Block mode, Business Request access end to end.
2. Release gate from section 11.
Phase 5, Home edition (about 3 days):
1. Hello key credential at enrolment, signed allow flow, exceptions page, limits.
Later: Linux resolver, browser extension (Layer 3), categories (B-036).

## 13. Open questions for Gemini
1. Is returning 0.0.0.0 better than NXDOMAIN for browsers and Windows NCSI, or does it cause other problems?
2. Is the Hello key credential flow callable from a Go tray app without a packaged app identity, and what is the cleanest fallback?
3. Can a standard user turn off SmartScreen or Network Protection once policy keys are set, and how fast does the agent need to notice?
4. Is the 2 percent feed safety check workable, or is there a better way to catch a poisoned or broken feed?
5. Any bypass we missed that a normal user or common malware uses today?

## Revision 2 after Gemini hostile review (2026-12-03)
Review saved in docs/research/b043-review-gemini.md. Items marked VERIFY must be proven on the Windows 10 22H2 and Windows 11 24H2 test VMs before code depends on them.

### R2.1 Home key registration (accepts Gemini 1, critical)
1. The Hello public key is registered only during Home enrolment, which runs from the elevated installer, and must be confirmed by the owner signing in to the Ruru Cloud account with a passkey. The pipe never accepts a new or replaced key.
2. Replacing the key (new PC, reset Hello) needs the same cloud passkey confirmation, and the cloud shows the change in the owner's activity log and sends an email.
3. Key creation uses NCrypt with the Microsoft Passport key storage provider from the unpackaged tray, not the WinRT KeyCredentialManager, which needs package identity. VERIFY both claims with a small spike before Phase 5.
4. Fallback without Hello: Windows credential prompt, marked reduced assurance in the audit log, and Always is not offered in that mode.

### R2.2 Blocked answer (changes section 3 Layer 2 item 3)
Answer NXDOMAIN with an SOA so the negative TTL is 5 s, not 0.0.0.0. With WFP limiting port 53 and 853 and DoH disabled, there is no other resolver to fall back to. Gemini says Windows routes 0.0.0.0 to loopback; Claude believes connect to 0.0.0.0 fails on Windows, but the point is moot. NCSI hosts (msftconnecttest.com, msftncsi.com) go on the critical allowlist.

### R2.3 No NRPT lease (corrects section 3 Layer 2 item 7)
NRPT has no lease. The lease is Ruru's own registry value beside the rule, read only by Ruru's boot cleanup. The watchdog waits on the agent process handle (WaitForSingleObject) instead of polling a heartbeat, both services get SCM failure actions, and the service removes Ruru NRPT and WFP state at start before anything else.

### R2.4 Loops and IPv6 (accepts Gemini 4)
1. Upstream list excludes 127.0.0.0/8, ::1 and our own address, so a VPN or ICS that points DNS at loopback cannot cause a forwarding loop; if no usable upstream remains, Ruru removes its NRPT rule and reports Degraded (fail open).
2. WFP filters on both ALE connect V4 and V6 layers. Link local IPv6 DNS allowed only when it is the interface's active DNS server.
3. Kill and bypass tests gain an IPv6 only DNS case.

### R2.5 Business approvals (accepts Gemini 5 with a change)
1. Default approval scope is this device for 24 hours.
2. Approve for Client and Always need a fresh passkey step up, and are blocked outright for malware and C2 categories unless the owner role approves.
3. The inbox shows the feed category in red next to Approve, and the domain both as Unicode and as punycode with a mixed script warning.
4. Rejected: refusing all xn-- names. Real NZ sites use macrons (Maori words) and need punycode; a homoglyph warning is the right tool, not a ban.

### R2.6 Leaner build (accepts Gemini 6)
1. DNS wire format: golang.org/x/net/dns/dnsmessage (Go team module, also gives idna for H1). Adds golang.org/x/net to go.mod after the THIRD_PARTY.md vetting. miekg/dns and an own parser are dropped.
2. Feed safety: section 4 item 4 is replaced. The server checks every feed update against a top 10,000 benign domains list plus the critical allowlist and every Client allow list; any hit quarantines that update for admin review. No per user lookup history is kept for this. Licence of the benign list (Tranco or other) goes into docs/research/web-feeds-licences.md.

### R2.7 Policy hardening (accepts answers to Q3 and Q5, VERIFY)
1. Layer 1 writes the Group Policy registry values (Network Protection, SmartScreen, Edge, Chrome) from the SYSTEM service instead of Set-MpPreference, so standard users cannot undo them. VERIFY on the VMs how Tamper Protection treats these writes.
2. The agent subscribes to Defender Operational configuration change events (Gemini says event 5007, VERIFY) and re checks policy within 2 s, plus a 5 minute safety poll.
3. Firefox: DNSOverHTTPS with Enabled false and Locked true through the Firefox enterprise policy. Chrome and Edge DnsOverHttpsMode off as mandatory HKLM policy.
4. Known v1 gap stated in docs: portable browsers with hardcoded DoH over 443 bypass Layer 2 until the browser extension or a DoH endpoint block list exists. QUIC and ECH do not affect DNS filtering, since the name is still resolved through Windows unless DoH is used.

### Next step
Antigravity builds Phase 1 from 8 Dec with these revisions. The VERIFY items in R2.1 and R2.7 become a first spike task on the test VM.

## Revision 3: threat source (2026-12-03)
Section 4 is replaced by ADR-045: Quad9 over DoH as protective upstream for paid editions, internal names to adapter DNS, fail open to adapter DNS, local Client lists on top, no bundled third party feed. The top 10,000 benign list check from R2.6 applies only to feeds a Community self hoster adds.
