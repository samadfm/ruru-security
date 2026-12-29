<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| Latest release | Yes |
| Previous release | Security fixes only (90 days after new release) |
| Older releases | No |

During beta, security fixes are provided for the latest release only. Update to the latest release before reporting a problem.

## Reporting a Vulnerability

**Do not open a public issue for a security problem.**

Use GitHub Private Vulnerability Reporting: open the Security tab of this repository and choose Report a vulnerability. This is the only supported channel until a dedicated security mailbox is published.

Reports stay private between you and the maintainers until a fix is ready.

### What to include

- Affected version(s) and component(s) (server, console, Windows agent, Linux agent, updater, installer)
- Operating system and architecture
- Short description of the vulnerability
- Steps to reproduce (or proof of concept if safe to share)
- Impact assessment (what an attacker could achieve)
- Any logs or screenshots with secrets and personal data removed
- Whether you have disclosed this elsewhere

### What not to include

- Passwords, private keys, tokens, or credentials
- Personal information not needed to explain the issue
- Exploit code that could be used against real systems

## Response Timeline

| Phase | Target |
|-------|--------|
| Acknowledgment | Within 72 hours |
| Initial assessment | Within 7 business days |
| Status update | Every 7 business days until resolved |
| Fix released | As soon as possible, prioritized by severity |

The reporter will be kept informed throughout the process. We aim to credit reporters in the release notes (with permission).

## Scope

### In Scope

Reports are in scope when they show a security problem in Ruru's released software:

- Access control failures (tenant isolation bypass, role escalation)
- Tenant data exposure (cross tenant data leak)
- Remote code execution (on server or agent)
- Command injection or argument injection
- Unsafe update acceptance (bypassing signature verification)
- Bypassing approval or audit controls (step up, 2 person approval, signed commands)
- Authentication bypass (passkey, session, MFA)
- CSRF, XSS, or SSRF in the console
- Cryptographic weaknesses (key management, signature verification)
- Supply chain issues in our dependencies

### Out of Scope

The following are outside scope:

- Vulnerabilities in unsupported versions
- Issues that require control of the target computer as its administrator or root user
- Denial of service caused only by unusually large traffic (no application logic flaw)
- Problems in third party software that do not result from Ruru's use of it (contact the affected supplier)
- Missing security features that are documented as not implemented
- Theoretical attacks without a practical demonstration
- Social engineering, phishing, or physical attacks
- Issues in the Ruru Cloud hosted service (separate reporting channel)

## Safe Testing

We encourage responsible security research. Follow these guidelines:

- Test only systems you own or have clear written permission to assess.
- Use a test installation (do not test against production customer data).
- Avoid accessing, changing, or deleting another person's data.
- Do not disrupt services, persist access, or pivot to other systems.
- Do not publish details while a report is being reviewed.
- If you make a good faith effort to follow these limits, we will not pursue legal action over that testing.

## Vulnerability Disclosure Process

1. **Report received** — Acknowledged within 3 business days.
2. **Triage** — Maintainers assess severity, reproducibility, and impact.
3. **Fix development** — Fix developed in a private fork/branch.
4. **Testing** — Fix tested against regression suite and security tests.
5. **Coordinated disclosure** — Reporter informed of fix timeline.
6. **Release** — Security fix released as a patch version.
7. **Advisory** — GitHub Security Advisory published with CVE (if assigned).
8. **Credit** — Reporter credited in release notes (with permission).

## Severity Rating

We use CVSS 4.0 for scoring. Severity determines priority:

| CVSS Range | Severity | Target Fix |
|------------|----------|------------|
| 9.0–10.0 | Critical | Within 7 days |
| 7.0–8.9 | High | Within 14 days |
| 4.0–6.9 | Medium | Within 30 days |
| 0.1–3.9 | Low | Next scheduled release |

## Security Architecture Highlights

Ruru is designed so that security does not depend on attackers not knowing how it works. Key principles:

- **Signed binaries and updates** — Offline Ed25519 keys, TUF style. No one can swap Ruru for a fake.
- **Strict privilege separation** — Agent runs as SYSTEM/root but only executes typed, signed commands. No shell, no arbitrary execution.
- **Multi tenancy by default** — PostgreSQL `FORCE ROW LEVEL SECURITY` on every tenant table. Application role cannot bypass.
- **Mutual TLS with certificate pinning** — Agent connects out only. CA has X.509 Name Constraints limiting permitted DNS and IP ranges.
- **Passkey only admin authentication** — Phishing resistant. Server side sessions with version binding.
- **Signed command pipeline** — Every device action is a signed envelope verified by the agent. Replay protection, schema validation, expiry.
- **Memory safe Go** — No kernel driver, no CGO in core.
- **Supply chain hardening** — Pinned dependencies, checksums, `govulncheck`, `osv-scanner`. SBOM per release is planned. Reproducible builds are a goal and are not claimed yet.

See `docs/THREAT_MODEL.md` and `docs/ARCHITECTURE.md` for full details.

## Security Testing Coverage

Our CI runs on every change:

| Area | Test |
|------|------|
| Tenant isolation (RLS) | `go test ./internal/server/isolation/...` |
| Admin auth (passkey, session, step up) | `go test ./internal/server/auth/...` |
| CSRF / Fetch Metadata | `go test ./internal/server/api/... -run CSRF` |
| Signed commands (verify, replay, schema) | `go test ./internal/signedcmd/...` |
| Release signing (verify, rollback, quarantine) | `go test ./internal/release/... ./cmd/ruru-server/... -run Update` |
| Agent enrollment (mTLS, CA constraints) | `go test ./internal/server/enroll/...` |
| Password pepper / rehash | `go test ./internal/server/api/... ./internal/server/auth/... -run Pepper` |
| Audit immutability | `go test ./internal/server/api/... ./internal/server/isolation/... -run Audit` |
| OIDC RBAC / isolation | `go test ./internal/server/api/... -run OIDC` |
| Health exemptions | `go test ./internal/server/api/... -run HealthExemption` |
| Install code spike alert | `go test ./cmd/ruru-server/... -run Spike` |
| Go security scanners | `gosec`, `staticcheck`, `govulncheck`, `osv-scanner` |
| Secret scanning | `gitleaks` |
| Dependency age | 7 day cooldown on `go.sum` and `package-lock.json` |
| Console | `svelte-check`, ESLint, `npm audit` |

## Bug Bounty

No paid bug bounty is offered. We welcome responsible disclosure and will credit reporters in advisories.

## Contact

- Security reports: GitHub Private Vulnerability Reporting on this repository
- General questions: GitHub Discussions
- Non security bugs: GitHub Issues