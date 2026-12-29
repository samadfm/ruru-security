# Security track (continuous, owner rule 2026-12-02)

Owner rule: security is checked at every stage and also continuously in the background. Nothing ships with a known vulnerability, suspicious code or an unexplained dependency.

## 1. Gates on every commit (scripts/check.ps1, 17 today)
gofmt, go vet, staticcheck, gosec, govulncheck, gitleaks, SPDX headers, dependency age, svelte-check, eslint, npm audit, isolation and auth suite, reproducible cross build with checksums.
Adding in Sprint 2: osv-scanner (gate 18), Go native fuzz tests for every parser that reads untrusted input (agent telemetry, env file, hostnames, otpauth, migrations), race detector run where a C compiler is available.

## 2. Human style review on every session (Claude)
Every diff is read line by line before approval, with this checklist: input validation and length caps, authz and RLS on every query, secrets never logged, no shell out, no new network destinations, no unsafe without a size proof, no new dependency without age, licence and maintainer check, error paths fail closed, tests prove the negative case, and every packaging script change must be executed once under Windows PowerShell 5.1 before handover. Findings go into COMMS and are fixed in the next session.

## 3. Daily background sweep (scheduled task, Claude)
Once a day on the owner's PC: pull the latest commit into C:\RURU-build, run all gates plus osv-scanner, diff every commit since the last sweep for suspicious patterns (exec, new hosts, encoded blobs, disabled checks, nosec added, new deps), and post a short report in COMMS. Critical findings are raised to the owner at once.

## 4. Hostile review (Gemini, standing chat) at the end of each stage, plus before any public release.

## 5. Tool vetting rule
A security tool is used only after checking: who maintains it, licence, recent compromise history, release signing or provenance, pinned version installed through a verified channel. If any doubt appears, it is dropped.
Adopted: govulncheck (Go team), gosec, staticcheck, gitleaks, osv-scanner v2.7.0 (Google, Apache 2.0, SLSA 3, installed with go install at a pinned version through the Go checksum database).
Rejected: Trivy and its GitHub Actions (compromised February and March 2026, malicious v0.69.4 release and poisoned action tags). Semgrep registry rules (Semgrep Rules License forbids use in a SaaS offering, which conflicts with Ruru Cloud); Opengrep with our own rules may be evaluated later.
For GitHub (release track): every action pinned by full commit SHA, never by tag; CodeQL, OpenSSF Scorecard and a workflow linter before the repository goes public.

## 6. Findings log
2026-12-02: osv-scanner found GHSA-ghv9-86vm-4v8m (cross-spawn 7.0.6, dev dependency, Windows batch argument injection, CVSS 9.2, published 2026-12-01). Exposure low (build tool, trusted arguments). Fix in Sprint 2 Session A: npm override to 7.1.0 after provenance check; npm audit did not report it.
2026-12-02: setup accepted 123456 as console hostname (MSG-0138), fix in Sprint 2 Session A.2026-12-02: Live probe of the owner's server. Console answers on localhost, 192.168.77.15 and lab-pc-01 (LAN rule Domain and Private, LocalSubnet: correct). Found 2 leftover Windows Query User firewall rules (TCP and UDP, Inbound Allow, Public profile, any port, any remote) for a test binary C:\ruru-build\out\ruru-server.exe, created when a firewall prompt was accepted during an earlier smoke test. Not the installed service, but a standing hole if that binary runs on a public network. Owner asked to delete them. Rule for all future smoke tests: bind 127.0.0.1 only so no firewall prompt appears. Response headers lack HSTS, COOP, CORP, Permissions-Policy and a full CSP: covered by B-006 in Sprint 2 Session A.

2026-12-02 Security sweep MSG-0159 (c22252d..c375c6d, all gates pass except 1 flaky go test, osv and govulncheck clean, no tampering): F1 Medium 0009 ruru_prune_score_history_partitions SECURITY DEFINER granted to ruru_app can drop all tenants history, revoke or floor retention. F2 Low ruru_ensure_score_history_partition accepts any date, bound it. F3 Low PG RLS invariant tests skip without RURU_TEST_OWNER_DSN so the gate does not prove FORCE RLS. F4 Low agentapi egress and LAN IPs not validated as IPs. F5 Low Console CA constraints widened to all RFC1918, record in threat model. F6 Low LAN firewall rule pinned to DHCP IP. F7 Info broad sequence grant. F8 Info flaky Tier0 pipe stop test.

2026-12-06 Security sweep MSG-0180 (c375c6d..eced8f5, all gates pass, osv and govulncheck clean, no tampering): G1 Medium tray shows green Protected even with Defender real time off or unknown (ComputeTrayState ignores Defender health). G2 Medium tray WM_COPYDATA odd CbData writes 1 byte past the buffer (main_windows.go:1171), same session process can also trigger scans. G3 Low agent controlled detected_at not bounded, detection history can grow without limit and future rows never pruned. G4 Low Linux SSH posture ignores sshd_config.d Include, false pass. G5 Low webguard fails open on names Normalize rejects. G6 Info reboot required probe errors when file absent. G7 Info stale dep age exceptions. G8 Info scan cancel loop not rate limited. Still open from MSG-0159: F1, F2, F4, F6, F7.