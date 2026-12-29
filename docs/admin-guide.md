# Admin Guide

This guide covers day to day administration of a Ruru Server installation.

## Table of contents

1. [Clients and device groups](#clients-and-device-groups)
2. [Policies and protection modules](#policies-and-protection-modules)
3. [Admin roles and MFA](#admin-roles-and-mfa)
4. [Single sign on (OIDC)](#single-sign-on-oidc)
5. [Email (SMTP) and alerts](#email-smtp-and-alerts)
6. [Reports](#reports)
7. [Password vault — Preview, off by default](#password-vault)
8. [Agent updates and rollout](#agent-updates-and-rollout)
9. [Backup and restore](#backup-and-restore)

---

## Clients and device groups

### What is a Client

A **Client** is a company or organization protected by this Ruru Server. In MSP terms, each Client is a separate tenant with complete data isolation.

- An MSP managing multiple companies creates one Client per company.
- A business using Ruru for itself creates one Client (their own company).
- The installation Owner can also create a Client for their own Ruru Server and office devices.

### Creating a Client

1. In the console, go to **Clients → Add Client**.
2. Enter:
   - **Name** (company name)
   - **Country** (for compliance and data residency)
   - **Contact email** (receives alerts and reports)
   - **Time zone** (for reports and schedules)
3. Click **Create Client**.

The Owner can also set a **Client plan** (Community, Business, Provider) which controls which modules are available.

### Device groups

Inside each Client, devices are organized into **groups** (for example `Laptops`, `Servers`, `Finance team`, `Reception`).

- Groups are used to assign policies and install commands.
- A device belongs to exactly one group.
- Create groups in **Client → Devices → Groups**.

### Moving devices between groups

1. Select one or more devices in the device list.
2. Click **Move to group**.
3. Choose the target group.
4. The device receives the new group's policy on its next heartbeat (within 60 seconds).

### Client settings

Each Client has settings accessible from the Client detail page:

| Setting | Description |
|---------|-------------|
| Contact email | Where alerts and reports are sent |
| Time zone | Used for schedules and report timestamps |
| Plan | Community / Business / Provider (controls available modules) |
| MSP notes | Internal notes for the MSP (not visible to Client admins) |
| Custom fields | Key value pairs for billing, contract ID, etc. |
| Email settings | Per Client alert recipients, digest frequency, quiet hours |
| Sites | Physical locations (office, datacenter) for network context |

### Deleting a Client

1. Go to **Clients**, select the Client.
2. Click **Delete Client**.
3. Type the Client name to confirm.
4. All devices, policies, alerts, and data are permanently deleted. This cannot be undone.

---

## Policies and protection modules

### Policy model

A **policy** is a versioned, signed document that defines the desired state for every protection module. Policies are assigned at three levels (most specific wins):

1. **Client default** — applies to all devices in the Client unless overridden.
2. **Group policy** — applies to all devices in a group.
3. **Device policy** — applies to a single device.

The console always shows the **effective policy** for each device (the merged result).

### Protection modules

Each module can be **On**, **Off**, or **Inherit** (use parent level setting). When a module is On, you choose a **template**:

| Module | Templates | What the admin controls |
|--------|-----------|-------------------------|
| Antivirus | Recommended, Strict, Custom | Real time protection, cloud protection, sample submission, PUA blocking, behaviour monitoring, network protection, controlled folder access, ASR rules, scan schedule, signature update interval |
| Security score | Recommended, Strict, Custom | Which posture checks run, score thresholds for alerts |
| EDR | Recommended, Strict, Custom | Which RDL rules are enabled, alert thresholds |
| USB control | Block all, Read only, Allow approved, Custom | Block / read only / allow list by device ID |
| Web protection | Malware & phishing only, Balanced, Strict, Custom | Block categories (adult, gambling, social, etc.), allow list, block list |
| Firewall | Office, Public WiFi, Server, Custom | Profiles on/off, inbound default, rules by program/port/address |
| Patching | Conservative, Balanced, Aggressive, Custom | Rings (Test, Early, Everyone), maintenance windows, deferral, reboot rules |
| Inventory | Always on (lightweight) | Collection frequency (cannot be turned off) |

### Creating a custom policy

1. Go to **Client → Policies → Create policy**.
2. Name it (for example `Finance laptops strict`).
3. For each module, choose **On/Off/Inherit** and select a template or **Custom**.
4. If **Custom**, configure each setting. Every setting has an InfoTip explaining what it does, the safe default, and when to change it.
5. Click **Save policy**.
6. Assign the policy to a group or device.

### Applying a policy

1. Select devices or a group.
2. Click **Choose protection**.
3. Tick the modules you want enabled.
4. For each ticked module, pick a template.
5. Review the summary: "12 devices will turn on USB control and block storage devices".
6. Click **Apply**.

**Bulk changes above 50 devices, or any change that turns protection off, need 2 person approval** (two admins with passkeys).

### Policy floor (safety net)

The agent enforces a **hardcoded floor** — certain settings can never be weakened below a safe baseline, even by policy:

- Real time protection cannot be turned off
- Drive root exclusions cannot be added
- SMBv1 cannot be enabled
- UAC cannot be turned off

To weaken a floor setting, an admin must use a **signed command with passkey step up** and the change **always expires** (default 24 hours, then reverts). This prevents a compromised admin session or hacked server from disarming the fleet.

### Viewing policy compliance

On the device page, the **Settings** tab shows:
- **Desired** (from effective policy)
- **Actual** (what the agent reports)
- **Last checked**
- **Drift** (if actual differs from desired, shown as an alert)

The agent re applies the desired state on every cycle. Drift is reported immediately.

---

## Admin roles and MFA

### Roles

| Role | Scope | Capabilities |
|------|-------|--------------|
| **Owner** | Installation | Everything. Creates Clients, manages other admins, manages licences, server settings, backup/restore. |
| **MSP Admin** | Installation | Manages all Clients, policies, alerts, reports. Cannot change Owner or server settings. |
| **Client Admin** | One Client | Manages devices, policies, alerts, reports for their Client only. |
| **Analyst** | One Client | Read access + Tier 1 actions (scan, patch, collect diagnostics). No policy changes. |
| **Viewer** | One Client | Read only. No actions. |

### Role assignment

- **Owner**: Created in setup wizard. Can promote other admins to Owner (requires 2 person approval).
- **MSP Admin**: Assigned by Owner in **Team → Admins**.
- **Client Admin**: Assigned by Owner or MSP Admin in **Client → Team**.
- **Analyst/Viewer**: Assigned by Client Admin in **Client → Team**.

### MFA requirements

| Role | MFA required | Allowed methods |
|------|--------------|-----------------|
| Owner | Yes | Passkey (WebAuthn) only |
| MSP Admin | Yes | Passkey only |
| Client Admin | Yes | Passkey only |
| Analyst | Yes | Passkey or TOTP (if Client policy allows) |
| Viewer | Yes | Passkey or TOTP (if Client policy allows) |

**Passkeys are required for every admin.** Passwords are optional (passkey only accounts are allowed). SMS is never allowed.

### Passkey step up

Certain sensitive actions require a **fresh passkey authentication** (step up), even if you already have a valid session:

- Changing server addresses
- Creating or revoking enrolment tokens
- Issuing signed commands that weaken protection (isolate, kill, quarantine, firewall allow)
- Changing admin roles or MFA settings
- Modifying OIDC or SMTP configuration
- Creating health exemptions
- Approving agent updates
- Backup and restore operations

The console will prompt you to touch your security key or use your platform authenticator.

### Session limits

- **Absolute timeout**: 12 hours
- **Idle timeout**: 30 minutes
- **Session version**: Any role change, MFA change, password change, or account disable bumps the session version, instantly logging out all sessions for that admin.

### Admin management

In **Team → Admins** (installation level) or **Client → Team** (Client level):

- **Invite admin**: Enter email, choose role. An invite link is sent (valid 24 hours, single use). If SMTP is not configured, a **Copy link** button appears.
- **Revoke admin**: Immediately revokes access, bumps session version.
- **Reset MFA**: Owner or Client Admin can reset another admin's MFA. The admin must re enroll a passkey on next sign in.
- **View sessions**: See all active sessions per admin, revoke individually.

### Owner lockout recovery

If the Owner loses all passkeys:

1. Use **recovery codes** printed at setup (store offline).
2. Or run the **break glass command** on the server machine:

   ```bash
   # Linux
   sudo ruru-server auth recover-owner --recovery-code <code>

   # Windows
   ruru-server.exe auth recover-owner --recovery-code <code>
   ```

Recovery codes are single use. Generate new ones in **Settings → Security → Recovery codes** after recovery.

---

## Single sign on (OIDC)

Ruru supports **OpenID Connect** for installation level (MSP staff) and per Client (Client's own Entra ID or Google Workspace).

### Supported providers

Tested with:
- Microsoft Entra ID (Azure AD)
- Google Workspace
- Authentik
- Keycloak

Any standards compliant OIDC provider should work.

### Configuration (installation level)

1. Go to **Settings → Single sign on → Installation**.
2. Click **Add provider**.
3. Enter:
   - **Display name** (shown on sign in page)
   - **Issuer URL** (for example `https://login.microsoftonline.com/<tenant-id>/v2.0`)
   - **Client ID** (from provider app registration)
   - **Client secret** (stored encrypted with master key)
   - **Scopes**: `openid email profile` (minimum)
   - **Admin claim**: Claim that identifies admins (for example `groups` or `roles`)
   - **Admin values**: Values that grant MSP Admin role (for example `RuruAdmins` group ID)
4. Click **Test connection** (verifies issuer, JWKS, token validation).
5. Click **Save** (requires Owner passkey step up).

### Configuration (per Client)

1. Go to **Client → Settings → Single sign on**.
2. Same fields as above, but **Admin values** grant **Client Admin** role for that Client.
3. Each Client can have its own provider (for example Client A uses Entra ID, Client B uses Google Workspace).

### How it works

- **Authorization code flow with PKCE**.
- **State and nonce** validated.
- **Exact issuer and audience checks**.
- **Signing algorithms allow list**: RS256, ES256 only (never `none` or HMAC).
- **Keys fetched from provider JWKS** and cached.
- **Accounts matched by provider issuer + subject ID**, never by email (prevents takeover via email change).
- **No automatic account creation by default**. Users must be invited first, then can link their OIDC identity.

### SAML

SAML is **not in the first release**. XML signature wrapping bugs keep appearing (for example ruby-saml in 2024 and 2025). When added, only through a strict, fuzzed implementation.

### SCIM

SCIM user provisioning is planned for a later phase.

---

## Email (SMTP) and alerts

### SMTP configuration

Only the **installation Owner** configures sending email. Clients never configure SMTP; each Client only has contact addresses.

1. Go to **Settings → Email (SMTP)**.
2. Choose a **preset** or **Other**:
   - **Microsoft 365**: Host `smtp.office365.com`, Port `587`, STARTTLS
   - **Google Workspace**: Host `smtp.gmail.com`, Port `587`, STARTTLS (requires App Password)
   - **Gmail**: Host `smtp.gmail.com`, Port `465`, Implicit TLS (requires App Password)
   - **Other**: Enter host, port, security (None/STARTTLS/Implicit TLS)
3. Enter:
   - **From address** (for example `ruru@yourcompany.com`)
   - **From name** (for example `Ruru Security`)
   - **Username** (usually the from address)
   - **Password** or **App Password** (stored encrypted with master key)
4. Click **Send test email** — shows plain result: sent, wrong password, blocked port, needs app password.
5. Click **Save** (requires Owner passkey step up).

A banner appears on **Team** and **Alerts** pages when SMTP is not configured.

### Alert rules

Alert rules define **who gets notified, when, and how**.

1. Go to **Settings → Alerts → Rules** (installation level) or **Client → Alerts → Rules** (Client level).
2. Click **Create rule**.
3. Configure:
   - **Name**
   - **Severity**: Act now / Important / Worth a look / For your information
   - **Categories**: Protection, Detection, Patch, Inventory, Health, Email, Identity
   - **Device groups**: Which groups trigger this rule
   - **Recipients**: Email addresses (installation contacts + Client contacts)
   - **Schedule**: Instant, Hourly digest, Daily digest
   - **Quiet hours**: For example 22:00–07:00 (Critical always goes through)
   - **Escalation**: If not acknowledged within X hours, notify additional recipients
   - **Deduplication**: Group similar alerts within X minutes
   - **Hourly cap**: Maximum alerts per hour per rule (prevents storms)
4. Click **Save**.

### Alert channels

| Channel | Configuration |
|---------|---------------|
| **SMTP** | Uses installation SMTP settings |
| **Microsoft Graph Send Mail** | Requires Microsoft 365 connector with `Mail.Send` |
| **Gmail API** | Requires Google Workspace connector with `gmail.send` |
| **Webhook** | HMAC SHA-256 signed, timestamp, retries with backoff, no redirects, private/loopback addresses refused unless explicitly allow listed |
| **Microsoft Teams** | Incoming webhook URL |
| **Slack** | Incoming webhook URL |
| **Self hosted push** | ntfy or Gotify (later phase) |

### Webhook security

- **HMAC SHA-256 signature** with timestamp — receiver can verify.
- **Secrets never appear in logs**.
- **No redirects followed**.
- **Private and loopback addresses refused** unless admin explicitly allows them (blocks SSRF).
- **Per Client and domain token bucket** with `Retry-After` honoured.

### Viewing and acknowledging alerts

- **Alerts page**: Filter by status (New, Acknowledged, Resolved), severity, Client, device.
- **Acknowledge**: Click **Acknowledge** on an alert. Records who and when.
- **Resolve**: Click **Resolve** — alert moves to Resolved, can add resolution note.
- **Bulk actions**: Select multiple alerts, choose Acknowledge or Resolve.

---

## Reports

### Report types

| Report | Frequency | Audience | Content |
|--------|-----------|----------|---------|
| **Monthly security report** | Monthly | MSP → Client, Client admin | Score trend, protection coverage, alerts by severity, top threats, patch compliance, email threats blocked |
| **Weekly summary** | Weekly | Client admin | Open alerts, devices needing attention, patch status |
| **Patch compliance** | On demand | Client admin | Missing patches by device, ring, severity |
| **Device inventory** | On demand | Client admin | Hardware, software, OS, last seen |
| **Audit export** | On demand | Owner, compliance | Immutable audit log for a date range |

### Generating reports

1. Go to **Reports** (installation or Client level).
2. Choose report type.
3. Select date range, Clients (for MSP), format (PDF, CSV).
4. Click **Generate**.
5. Download when ready, or schedule email delivery.

### Monthly report for MSPs

MSPs can generate **one PDF per Client** to send to their customers. The report uses the installation's branding (logo, colors, support contact) and is written in plain English for non technical recipients.

### Report scheduling

1. Go to **Reports → Schedules**.
2. Click **Create schedule**.
3. Choose report, frequency, recipients, format.
4. Reports are sent from the installation's SMTP address.

---

## Password vault

### What it is

The password vault is a **Preview feature**, off by default. The installation Owner enables it in **Settings → Vault**.

Ruru can deploy and manage an **unmodified vault server** (AGPL, compatible with common vault clients) as a separate service per installation.

- Users use the existing open source compatible vault clients (browser extensions, desktop, mobile).
- Ruru never patches vault server code; it wraps it.
- No third party trademark in Ruru product name or marketing.

### What Ruru adds

- 1 click deploy
- Automatic security updates within hours (vault server had CVE-2025-24365, CVE-2025-24364, authorization bypass in 2026)
- Hardened defaults:
  - User created organizations off
  - Admin panel off or reachable only from Ruru Server
  - Signups off, invitations only
  - Argon2id KDF enforced
  - Minimum master password policy
  - 2FA required
- Organizations and collections provisioned from Ruru Clients and roles
- SSO through Ruru identity
- Encrypted, tested backups
- Health and version alerts
- Audit events into Ruru audit log
- Reports (weak, reused, breached password counts — no secrets ever leave the vault)

### Enabling the vault

1. Go to **Settings → Vault** (installation level, Owner only).
2. Click **Enable the vault server**.
3. Choose:
   - **Domain** (for example `vault.ruru.example.com`)
   - **Database** (separate PostgreSQL database, own credentials)
   - **Backup schedule** (daily encrypted backup to configured location)
4. Click **Deploy** (Owner passkey step up).
5. Ruru provisions vault server, configures it, and starts it.

### User access

- Users sign in to the vault using their Ruru credentials (or SSO).
- The vault is only accessible from the Ruru Server network (or via the Console if configured).
- Admins manage users and collections from the Ruru Console.

### Lessons from LastPass 2022 breach

- Vault backups are themselves secrets (encrypted with a separate key, stored apart from the database host).
- Admin path to production uses phishing resistant MFA.
- Strong memory hard KDF for every account; old accounts forced to upgrade.

---

## Agent updates and rollout

### Update model

- **Server is the TUF mirror** for its agents.
- Admin approves agent versions by **ring**: Canary → Early → Everyone.
- **Offline Ed25519 signing**: Release bundles signed with offline keys. Agent verifies with pinned public keys compiled into binary.
- **Atomic swap** with `.prev` backup, health check, automatic rollback on failure.
- **Canary rule**: 1 device per Client, soak time, pause on failure.

### Managing updates

1. Go to **Settings → Agent updates**.
2. **Available versions** shows releases fetched from the update mirror (or uploaded manually).
3. For each version, choose **Ring assignment**:
   - **Canary**: 1 device per Client (automatic)
   - **Early**: Opt in devices/groups
   - **Everyone**: All remaining devices
4. Click **Approve version** (Owner passkey step up).
5. The server offers the version via `/agent/v1/policy`. Agents pick it up on next policy poll.

### Manual device update

1. Go to **Device → Actions → Update agent**.
2. Choose version (must be approved for that device's ring).
3. Click **Update now** (passkey step up for Tier 2 action).
4. Agent downloads, verifies, swaps, health checks, reports result.

### Rollback

If a device fails health check after update:
- Agent automatically rolls back to `.prev` binary.
- Reports failure to server.
- Server pauses that version **installation wide** (canary rule).
- Admin alerted.

To manually rollback a version:
1. Go to **Settings → Agent updates**.
2. Click **Pause version** (Owner passkey step up).
3. Devices on that version will roll back on next check.

### Offline release code

If a device is isolated and cannot reach the server, the Owner can generate a **device bound release code**:

1. Go to **Device → Actions → Generate release code**.
2. Enter device ID, target version.
3. Copy the code.
4. On the isolated device, run:

   ```bash
   # Windows
   ruru-agent apply-release <code>

   # Linux
   sudo ruru-agent apply-release <code>
   ```

The code is signed by the offline key and bound to that device's certificate.

---

## Backup and restore

### What is backed up

| Data | Method | Frequency | Retention |
|------|--------|-----------|-----------|
| **PostgreSQL database** | `pg_dump` (custom format, compressed) | Daily (configurable) | 30 days (configurable) |
| **Master key** | File copy (`/etc/ruru/keys/master.key` or `C:\ProgramData\Ruru\Keys\master.key`) | On change | Indefinite (manual) |
| **Console CA** | File copy (DataDir) | On change | Indefinite |
| **Agent release bundles** | Directory sync (`/var/lib/ruru/server/releases`) | On change | Indefinite |
| **vault server database** | Separate encrypted dump | Daily | 30 days |

### Backup configuration

1. Go to **Settings → Backup** (Owner only).
2. Configure:
   - **Schedule**: Daily at specific time (default 02:00 local)
   - **Destination**: Local path, S3 compatible, SFTP, or Azure Blob
   - **Encryption**: AES-256-GCM with a backup key (derived from master key, separate from DB encryption)
   - **Retention**: Days to keep (default 30)
   - **Test restore**: Weekly automatic test restore to a temporary database (verifies backup integrity)
3. Click **Save** (Owner passkey step up).

### Manual backup

```bash
# Linux
sudo ruru-server backup --output /path/to/backup-$(date +%F).enc

# Windows
ruru-server.exe backup --output C:\Backups\backup-$(date +%F).enc
```

The backup file contains:
- Encrypted database dump
- Master key (encrypted with backup key)
- Console CA
- Manifest with version, timestamp, checksums

### Restore

**Restore requires Owner passkey step up and a maintenance window.**

1. Go to **Settings → Backup → Restore**.
2. Choose backup file (from configured destination or upload).
3. Enter **restore confirmation phrase** (shown on screen, must type exactly).
4. Click **Start restore** (Owner passkey step up).

The restore process:
1. Stops `ruru-server` service.
2. Restores PostgreSQL database.
3. Restores master key, Console CA, release bundles.
4. Runs any pending migrations.
5. Starts `ruru-server` service.
6. Verifies health endpoints.

### Break glass restore (server offline)

If the server is completely lost:

1. Provision a new server (Windows or Linux).
2. Install Ruru Server (but **skip database init** with `-SkipDatabaseInit` / `--skip-db-init`).
3. Copy the master key file to the new server's key location.
4. Copy the Console CA to the new server's DataDir.
5. Run:

   ```bash
   # Linux
   sudo ruru-server restore --backup-file /path/to/backup.enc --master-key /etc/ruru/keys/master.key

   # Windows
   ruru-server.exe restore --backup-file C:\Backups\backup.enc --master-key C:\ProgramData\Ruru\Keys\master.key
   ```

6. Start the service.

### vault server backup

vault server backups are separate:
- Encrypted with a **different key** (not the Ruru master key).
- Stored in a **different location** (configured separately).
- Tested weekly.

See **Vault → Backup** in the console.

### Verification

- **Weekly test restore** runs automatically (restores to temp DB, verifies schema, counts rows).
- **Monthly manual test** recommended: restore to a staging server, verify console loads, agents can connect.
- **Backup alerts**: If backup fails or test restore fails, a critical alert is raised immediately.