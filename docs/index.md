# Ruru Documentation

Welcome to the Ruru documentation. Ruru is open source, self hosted endpoint protection and management for small businesses and managed service providers.

## Getting started

| Guide | Description |
|-------|-------------|
| [Quick start (Windows)](../README.md#quick-start-in-5-minutes-windows) | Install the server on Windows in 5 minutes |
| [Windows Server install guide](deploy/windows-server.md) | Full Windows Server installation with PostgreSQL |
| [Ubuntu / Debian Server install guide](deploy/linux-server.md) | Install on Ubuntu 24.04 LTS or Debian 12 |
| [Behind NAT (office network)](deploy/office-nat.md) | Server inside office LAN with port forwarding |
| [Behind a reverse proxy](deploy/reverse-proxy.md) | nginx, HAProxy, or Caddy with TCP passthrough for agents |
| [Azure VM](deploy/azure-vm.md) | Deploy on a Microsoft Azure VM |
| [Home lab](deploy/home-lab.md) | Dynamic IP, DDNS, CGNAT workarounds |

## Agent installation

| Platform | Guide |
|----------|-------|
| Windows | [Agent install — Windows](agent-install-windows.md) |
| Linux | [Agent install — Linux](agent-install-linux.md) |
| macOS | [Agent install — macOS](agent-install-macos.md) |

## Administration

| Topic | Guide |
|-------|-------|
| Clients and device groups | [Admin guide — Clients](admin-guide.md#clients-and-device-groups) |
| Policies and protection modules | [Admin guide — Policies](admin-guide.md#policies-and-protection-modules) |
| Admin roles and MFA | [Admin guide — Roles and MFA](admin-guide.md#admin-roles-and-mfa) |
| Single sign on (OIDC) | [Admin guide — SSO](admin-guide.md#single-sign-on-oidc) |
| Email (SMTP) and alerts | [Admin guide — Email and alerts](admin-guide.md#email-smtp-and-alerts) |
| Reports | [Admin guide — Reports](admin-guide.md#reports) |
| Password vault | [Admin guide — Vault](admin-guide.md#password-vault) |
| Agent updates and rollout | [Admin guide — Updates](admin-guide.md#agent-updates-and-rollout) |
| Backup and restore | [Admin guide — Backup and restore](admin-guide.md#backup-and-restore) |

## User guides

| Audience | Guide |
|----------|-------|
| Client users (business employees) | [Client user guide](user-guide-client.md) |
| Home users (personal devices) | [Home user guide](user-guide-home.md) |

## Reference

| Document | Description |
|----------|-------------|
| [API overview](API.md) | REST API, metrics, webhooks, event export, MCP server |
| [Architecture](ARCHITECTURE.md) | Component diagram, process model, security boundaries |
| [Threat model](THREAT_MODEL.md) | STRIDE analysis, trust boundaries, mitigations, tests |
| [Security design](SECURITY.md) | Secure coding rules, release security, vulnerability reporting |
| [Features](FEATURES.md) | Feature catalogue with phases |
| [Platform](PLATFORM.md) | Platform overview, agent, server, enrollment, policies |
| [Device management](DEVICE_MANAGEMENT.md) | Inventory, response actions, settings, patching, dashboards |
| [Detection and response](DETECTION_RESPONSE.md) | Email security, ITDR, XDR, MDR |
| [Onboarding and modules](ONBOARDING_AND_MODULES.md) | Setup wizard, Clients, modules, entitlements |
| [UX standard](design/UX-STANDARD.md) | Console design rules |
| [Decisions](DECISIONS.md) | Architecture decision log |
| [Business model](BUSINESS.md) | Editions, pricing, licence keys, payments |

## Community and contribution

| Document | Description |
|----------|-------------|
| [Contributing](CONTRIBUTING.md) | Build, test, code review, contributor agreement |
| [Code of conduct](CODE_OF_CONDUCT.md) | Contributor Covenant |
| [Governance](GOVERNANCE.md) | Project governance, maintainers, release process |
| [Security policy](../SECURITY.md) | Vulnerability reporting, supported versions, scope |
| [Changelog](../CHANGELOG.md) | Release history starting at 0.1.0 |
| [FAQ](FAQ.md) | Common questions including why Defender, what Ruru does not do, and preview features |
| [Licence FAQ](LICENSE-FAQ.md) | AGPL v3 and Apache 2.0 explanations |

## Quick links

- [GitHub repository](https://github.com/ruru-security/ruru)
- [Release notes](https://github.com/ruru-security/ruru/releases)
- [Security advisories](https://github.com/ruru-security/ruru/security/advisories)
- [Issue tracker](https://github.com/ruru-security/ruru/issues)
- [Discussions](https://github.com/ruru-security/ruru/discussions)

## Version notice

This documentation matches the code in the repository. Features marked with a phase number (Phase 2, Phase 3, etc.) are on the roadmap and not yet released. The current released version is shown in the [changelog](../CHANGELOG.md).