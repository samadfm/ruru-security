# Ruru Security Design

A security product that runs with high privilege is itself a target. This file is the threat model and the rules that keep Ruru from becoming the weakest part of the machine.

## 1. Assets we protect

* The user's device and data
* Ruru's own binaries, rules and configuration
* Ruru's event store, which can contain sensitive metadata
* The update channel

## 2. Threat model

| Threat | Example | Control |
|---|---|---|
| Malware disables Ruru | Stops the service or deletes files | Service recovery, file ACLs, Defender tamper protection, heartbeat alert in console |
| Local privilege escalation through Ruru | Low privilege or same user malware sends crafted request to core | 2 tier pipes (ADR-006), elevated token check for Tier 2, fixed command allow list, strict schema validation, no generic execute, security weakening actions never exposed |
| Parser exploitation | Malicious document or archive crashes the scanner | Untrusted file parsing only in reduced privilege workers (ADR-008, ADR-010) |
| Command injection | File name with shell characters reaches a PowerShell call | Never build command strings; pass arguments as arrays; prefer WMI and Windows APIs over shell |
| Malicious rule or update | Attacker serves a fake rule bundle | Ed25519 signature check with pinned public key before loading |
| Console hijack | Another local user or a web page calls the console API, or DNS rebinding | Loopback only, random port, one time bootstrap token, HttpOnly SameSite=Strict cookie, CSRF token, Host, Origin and Sec-Fetch-Site checks, strict CSP (ADR-007) |
| Sensitive data leakage | Event store or logs contain card numbers | Vault stores hashes and counts only, logs never contain matched values |
| AI prompt injection | Malicious file name tries to instruct the model | AI receives redacted, structured data; AI output is display only and can never trigger actions |
| Supply chain | Compromised dependency | Minimal dependencies, pinned versions, checksums, govulncheck, SBOM per release |
| Denial of service | Event flood fills disk or CPU | Rate limits per source, bounded queues, retention caps |

## 2a. Known limits we accept

* Ruru runs without a kernel driver and without Protected Process Light. An attacker who already has SYSTEM or Administrator rights can stop Ruru; we detect and alert on that where possible but cannot prevent it.
* Telemetry comes from user mode ETW providers and event logs (ADR-011), so some low level techniques will not be visible.
* When Microsoft Defender Tamper Protection is on, some Defender settings can only be changed by the user in Windows Security. Ruru guides the user and never tries to bypass it.

## 3. Secure coding rules

1. No `exec.Command` with strings built from data. If a process must run, the binary path is a constant and arguments come from a fixed list.
2. All input from the pipe, the console API, the file system and event data is validated against a schema before use.
3. Paths are cleaned and checked against allowed roots before any file action.
4. Every response action is logged with who, what, when and why.
5. Errors never return internal paths or stack traces to the console.
6. No secrets in source, sample config or logs. Use DPAPI for anything secret at rest.
7. Default deny for every network feature.
8. Every new IPC command needs a test that sends malformed input.

## 4. Required tooling before any merge

* `go vet`, `staticcheck`, `gosec`, `govulncheck`
* Unit tests with race detector
* Semgrep with our rule set
* Svelte: `npm audit`, ESLint, TypeScript strict mode
* Secret scanning (gitleaks)

## 5. Release security

* Binaries signed with a code signing certificate (to obtain before public release).
* Reproducible builds where possible.
* SBOM published with each release.
* Rule bundles signed with a separate key kept offline.
* Independent security review before version 1.0.

## 5a. Why open code is still secure

Ruru's source code will be public, so anyone can read it. That is a strength, not a weakness: security must never depend on attackers not knowing how Ruru works. It depends on:

* Signed binaries and signed updates (`docs/UPDATES.md`), so nobody can swap Ruru for a fake.
* Strict privilege separation and the IPC design (`docs/IPC.md`), so even full knowledge of the code gives no way in.
* Memory safe Go, no kernel driver, no CGO in core.
* Many eyes: every public reader is a potential reviewer.

## 5b. Finding and fixing our own weaknesses

Ruru must find its own bugs before attackers do.

| Practice | When |
|---|---|
| Threat model review for every new module | Before design is accepted |
| Cross review by the other agent, written as an attacker | Every change |
| Static analysis: gosec, staticcheck, Semgrep, CodeQL | Every change |
| Dependency checks: govulncheck, npm audit, SBOM diff | Every change and daily |
| Fuzzing of every parser and decoder (IPC, RES, RDL, posture YAML, update metadata) | Every change, plus long runs weekly |
| Self attack in the lab: try to abuse every IPC command, path rule and pipe from a standard user account | Every phase |
| Self integrity: core checks the Authenticode signature and hash of every Ruru binary at start and every hour; any mismatch raises a critical alert and stops loading that component | Always |
| Supply chain: pinned dependency versions with checksums, reproducible builds compared on 2 machines | Every release |
| External security review and public bug reporting | Before 1.0 |

## 6. Vulnerability reporting

Once public: report privately to a dedicated security address (to be created). We aim to acknowledge within 3 days.
