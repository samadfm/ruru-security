# Frequently Asked Questions

## General

### What is Ruru?

Ruru is open source, self hosted endpoint protection and management for small businesses and managed service providers. You run the server on your own hardware or cloud VM. Agents on Windows, Linux, and macOS connect out to the server over mutual TLS. Admins control everything from the server's web console.

### Who is Ruru for?

- Small and medium businesses that want to manage their own security
- Managed service providers (MSPs) managing multiple client companies
- IT teams that want a self hosted alternative to cloud only platforms

### Is Ruru free?

The **Community edition** is free, open source (AGPL v3), and self hosted. It includes the full protection feature set: Microsoft Defender management, EDR alerts, USB control, web filtering (malware and phishing), host firewall, Windows Update patching, security score, inventory, audit log, MFA with passkeys, and OIDC single sign on.

Paid editions (Business, Provider) add SAML/SCIM, advanced reports, compliance packs, high availability, white label branding, multi tenant Provider console, and priority support. **Protection itself is never paywalled.**

### What does "self hosted" mean?

You install the Ruru Server on your own infrastructure (Windows Server, Linux VM, Azure VM, etc.). You control the data, the network, and the updates. No data leaves your environment unless you configure an integration (for example, email security with Microsoft 365).

### Where can I run the server?

- Windows 11, Windows Server 2019/2022
- Ubuntu 24.04 LTS, Debian 12
- Any cloud VM (Azure, AWS, GCP, DigitalOcean, Hetzner, Linode, Vultr, NZ/AU providers)
- Behind NAT with port forwarding
- Behind a reverse proxy (nginx, HAProxy, Caddy) with TCP passthrough for agents

## Microsoft Defender

### Why does Ruru use Microsoft Defender?

Writing an antivirus engine and maintaining a signature feed is not realistic for a small team. Microsoft Defender is:

- Built into Windows (no extra install)
- Well tested by Microsoft's large security team
- Free for all Windows users
- Updated multiple times per day via cloud protection
- Backed by Microsoft's global threat intelligence

Ruru uses Microsoft Defender as its antivirus engine on Windows. We say this plainly and never claim our own detection engine. Ruru **manages, monitors, and explains** Defender — keeping it on, updated, and configured correctly — and adds web filtering, USB control, patching, EDR detection, and a password vault on top.

### Does Ruru have its own scanning engine?

**No.** On Windows, Ruru uses Microsoft Defender for all malware scanning. On Linux, Ruru uses ClamAV with YARA X (planned). On macOS, Ruru monitors XProtect status (planned).

We never claim to have our own scanning engine. The About screen in the console says: "Malware scanning by Microsoft Defender" or "Malware scanning by Apple XProtect".

### Can I use another antivirus alongside Ruru?

**No.** Running two real time antivirus products causes conflicts, performance problems, and reduced protection. Ruru manages Defender and will alert if another antivirus disables it.

### What if Defender misses something?

Ruru adds:
- **EDR detection**: ETW telemetry, RES events, RDL rules for behaviour based detection
- **YARA X scanning**: Targeted scans with custom rules (planned)
- **Web protection**: Blocks malware and phishing domains at DNS level
- **Ransomware canaries**: Files in protected folders that alert on first change
- **Threat intelligence**: Open threat feeds for hash, domain, and IP reputation

If you find a missed threat, report it to Microsoft (they improve Defender for everyone) and create a custom indicator or YARA rule in Ruru.

## Architecture

### How does the agent connect to the server?

1. Admin creates an **enrollment token** in the console (tied to a Client and device group, expires in 7 days, limited uses).
2. The install command downloads the agent bundle and the token.
3. Agent generates its own ECDSA P-256 key pair (private key never leaves the device; TPM 2.0 backed on Windows).
4. Agent sends a certificate signing request with the token to the server (mutual TLS, pinned CA).
5. Server verifies token, issues device certificate, records device.
6. Agent connects out to server on TCP 8443 (mTLS 1.3) and keeps a long lived HTTP/2 stream for instant commands.

**The agent never listens on any port. It only makes outbound connections.**

### Can agents connect through a proxy?

**Not for the agent port (8443).** The agent port uses mutual TLS with certificate pinning. Any HTTP/HTTPS terminating proxy (Cloudflare, Azure Application Gateway, nginx `http {}`, etc.) breaks the pinning.

Options:
- Direct port forward (recommended)
- TCP passthrough proxy: nginx `stream {}`, HAProxy `mode tcp`, or Caddy with `caddy-l4` module
- WireGuard/Tailscale tunnel for the agent port

The Console port (9443) can go behind a standard HTTPS reverse proxy (see `RURU_TRUSTED_PROXIES`).

### What ports does Ruru use?

| Port | Purpose | Expose to Internet? |
|------|---------|---------------------|
| 8443 | Agent enrollment, heartbeats, policy, reports, signed updates, commands | **Yes** (if managing remote devices). mTLS with pinned CA. |
| 9443 | Admin Console (Web UI + REST API) | **No by default**. Keep on LAN/VPN. Only expose behind reverse proxy with `RURU_TRUSTED_PROXIES` if remote admin access needed. |

### Is there a kernel driver?

**No.** A kernel driver needs Microsoft signing (ELAM) and a large team to keep safe. Ruru uses user mode Windows features only: WMI, MpCmdRun, ETW, Windows Firewall, Controlled Folder Access, Windows Update Agent API.

### How does multi tenancy work?

PostgreSQL 16 with `FORCE ROW LEVEL SECURITY` on every tenant table. Policy `ruru_tenant_isolation` enforces `tenant_id = ANY(ruru_tenants())`. The application role `ruru_app` cannot bypass. The `ruru_owner` role is only for setup and migrations.

## Installation

### What are the server requirements?

- 2 vCPU, 4 GiB RAM minimum (for ~200 devices)
- PostgreSQL 16 (local or remote)
- Windows: Windows Server 2019+ or Windows 11, PowerShell 5.1+
- Linux: Ubuntu 24.04 LTS or Debian 12, systemd

### Can I use an existing PostgreSQL server?

Yes. Use `-SkipDatabaseInit` (Windows) or `--skip-db-init` (Linux) and set `RURU_DATABASE_DSN` in the environment file. The DSN must use the `ruru_app` role (NOSUPERUSER NOBYPASSRLS).

### Do I need a domain name?

**Strongly recommended.** Use a DNS name (for example `ruru.example.com`) not a bare IP. If your public IP changes, updating DNS keeps all remote agents connected. The agent TLS certificate must match the name.

### What if my ISP uses CGNAT?

Carrier Grade NAT (WAN IP in `100.64.0.0/10`) prevents port forwarding. Options:
- Ask ISP for static IPv4
- Use a VPS or Azure VM instead
- WireGuard/Tailscale tunnel from a VPS to your home server (TCP passthrough for agent port)

## Agent Management

### How do I add devices?

In the console: **Client → Devices → Add devices**. Choose OS and group. Copy the install command. Run it on the target device as Administrator (Windows) or root (Linux).

### Can I deploy via Intune / Group Policy / MDM?

Yes. The console provides an **MSI download** for Windows (also works with Intune, Group Policy, SCCM). For Linux, use DEB/RPM packages with your configuration management. For macOS, use PKG with your MDM (Jamf, Kandji, Mosyle, etc.).

### Can a user uninstall the agent?

**No.** Uninstall requires an **uninstall token** issued by the server for that specific device. The agent and updater watch each other and restart if stopped. Binary signature verified hourly.

### How do updates work?

1. Admin approves agent version by ring (Canary → Early → Everyone) in **Settings → Agent updates**.
2. Server offers version via `/agent/v1/policy`.
3. Agent downloads, verifies Ed25519 signature with pinned keys, checks SHA-256 of artifacts.
4. Atomic swap with `.prev` backup, health check, automatic rollback on failure.
5. Canary rule: 1 device per Client first, soak time, pause on failure.

### What if a device is offline during an update?

The agent picks up the update on its next policy poll when it comes back online. The server retains approved versions in the release directory.

## Features

### What protection modules are included?

| Module | Windows | Linux | macOS |
|--------|---------|-------|-------|
| Antivirus (Defender/XProtect/ClamAV) | Yes | Planned | Planned |
| Security score (posture) | Yes | Yes | Yes |
| EDR alerts | Yes | Planned | Planned |
| Response (isolate, kill, quarantine) | Yes | Yes | Planned |
| USB control | Yes | No | Planned (MDM) |
| Web protection (DNS filter) | Yes | Planned | Planned |
| Firewall | Yes | Yes | Planned |
| Patching (OS + apps) | Yes | Yes | Planned |
| Inventory | Yes | Yes | Yes |
| Email security | Server side | Server side | Server side |
| ITDR / XDR / MDR | Server side | Server side | Server side |
| Vault (password manager) | Server side | Server side | Server side |

### Can I customize posture checks?

Yes. Posture checks are YAML files in `posture/checks/`. You can add, modify, or disable checks. The console shows each check with an InfoTip explaining what it does and how to fix it.

### Does Ruru have a password manager?

The password vault is a **Preview feature**, off by default. The installation Owner enables it in **Settings → Vault**.

Ruru can deploy and manage an unmodified **vault server** server (AGPL, compatible with common vault clients). Ruru adds: 1 click deploy, automatic security updates, hardened defaults (signups off, invitations only, Argon2id KDF, 2FA required), organizations/collections from Ruru Clients, SSO, encrypted backups, audit integration, breach reports. Users use standard a password manager apps (browser extensions, desktop, mobile).

The browser extension for the password vault and AI safe paste is also a Preview feature, off by default. It is published first for Microsoft Edge. Managed Windows devices can receive it through the Edge enterprise policy.

## Security

### Is Ruru secure if the code is public?

Yes. Security does not depend on attackers not knowing how Ruru works. It depends on:

- Signed binaries and updates (offline keys) — nobody can swap Ruru for a fake
- Strict privilege separation — agent only executes typed, signed commands
- Multi tenancy by default — PostgreSQL RLS, app role cannot bypass
- Mutual TLS with certificate pinning — agent connects out only
- Passkey only admin auth — phishing resistant
- Memory safe Go — no kernel driver, no CGO in core

### What if the server is compromised?

- **Agents cannot be forced to run arbitrary commands**. Every command is a signed envelope verified by the agent against the offline public key. A compromised server cannot forge signatures.
- **Tenant data is isolated by RLS**. The database enforces isolation even if the application is compromised.
- **Agent identity keys are TPM backed** (Windows) — cannot be extracted.
- **Audit log is immutable** — INSERT only via SECURITY DEFINER function, no DELETE/UPDATE grants to app role.

### Does Ruru phone home?

**No.** The Community edition has no phone home telemetry. No outbound network calls unless you enable an integration (email security, SIEM export, webhooks, etc.). The agent only talks to your server.

### What about supply chain attacks?

- Minimal dependencies, all in `THIRD_PARTY.md` with licences
- Pinned versions with checksums (`go.sum`, `package-lock.json`)
- 7 day cooldown on new dependencies (enforced by CI)
- `govulncheck`, `osv-scanner`, `gosec`, `staticcheck` on every change
- SBOM per release
- Reproducible builds (`go build -trimpath`)
- `npm ci --ignore-scripts` for console (no install scripts)
- Offline signing keys for releases (never in CI)

## Licensing

### What licence is Ruru under?

- **Server, agents, console, core**: GNU AGPL v3
- **Posture catalogue, detection rules, RES schema, API clients**: Apache 2.0
- **Paid features**: Separate `ee/` folder under commercial licence

### Can I run Ruru for my clients as an MSP?

Yes. The Community edition allows you to create multiple Clients (tenants) and manage them from one server. Each Client has complete data isolation.

### What if I modify Ruru and offer it as a hosted service?

The AGPL v3 requires you to offer the corresponding source code (including your changes) to users of your modified version. Read the licence for exact terms.

### Do contributors need to sign a CLA?

Yes. Outside contributions need a signed Contributor Licence Agreement before merge. This allows the project to offer both AGPL and commercial licences. The CLA will be published at `CLA_LINK_TBD`.

## Troubleshooting

### Agent won't enroll

- Check `Test reachability` in **Settings → Server addresses** passes
- Verify port 8443 open in firewall (both directions)
- Check agent logs: Windows Event Viewer → Applications → RuruAgent, or `journalctl -u ruru-agent -f` on Linux
- Verify token not expired or already used (create new install command)

### Console shows certificate warning

- The installer trusts the Console CA in `LocalMachine\Root` (Windows) so Chrome/Edge/Firefox trust `https://localhost:9443`
- For LAN access, use the hostname (not IP) and ensure the CA is trusted on the admin machine
- For remote access behind reverse proxy, configure `RURU_TRUSTED_PROXIES` correctly

### Defender settings won't change

- **Tamper Protection** blocks programmatic changes to some Defender settings. Ruru guides the user to approve in Windows Security.
- Check **Protection → Antivirus** in console for guided fix steps.
- Ensure you're not trying to add drive root exclusions or disable real time protection (floor prevents this).

### Device shows offline

- Agent heartbeats every 60 seconds. Console marks offline after 3 missed heartbeats.
- Check agent service is running.
- Check network connectivity to server on port 8443.
- Check server `Test reachability` passes.

## Getting Help

### Where can I ask questions?

- **GitHub Discussions** for general questions
- **GitHub Issues** for bugs and feature requests (use templates)
- **Documentation**: `docs/index.md` and linked guides

### How do I report a security issue?

Email `security@ruru.security`. Do not open a public issue. See `SECURITY.md` for details.

### Is there commercial support?

Paid editions (Business, Provider) include email support with response time commitments. Community edition is community supported via GitHub.

## Preview and Beta features

The following features are Preview (off by default, enabled by the Owner in Settings):

- Password vault
- Browser extension (published first for Microsoft Edge; managed Windows devices receive it through Edge enterprise policy)
- Ransomware restore (audit only in this release)
- Software install (only from manifests signed with the offline release key)
- Application control (audit mode only)

The following feature is Beta (off by default, enabled by the Owner in Settings):

- Mac agent enrollment (via PKG or MDM)

There is no interactive remote shell in this release. Signed scripts remain as the way to run code on devices.

## Roadmap

See `docs/ROADMAP.md` and `docs/FEATURES.md` for planned features and phases. Major items:

- Phase 2: EDR detection, patching rings, third party app patching
- Phase 3: Response actions (isolate, kill, quarantine), cases, playbooks
- Phase 4: Email security, ITDR, XDR, web protection categories
- Phase 5: Data guard, vault server, AI assistant, AI safe paste
- Phase 6: Exploit protection, email gateway mode
- Phase 7: Secure banking mode
- Phase 8: Multi device Hub, family/business accounts

## Why the name "Ruru"?

Ruru is the Māori name for New Zealand's native owl (morepork) — alert and quiet in the dark. The geometric owl logo represents watchful protection. No spiritual claims or whakataukī. Māori cultural adviser consulted before public launch.