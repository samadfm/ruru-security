# Install Ruru Server on Windows Server

This guide covers installing Ruru Server on Windows Server 2019, 2022, or Windows 11 using the provided PowerShell installer.

## Prerequisites

- Windows Server 2019 or later, or Windows 11
- PowerShell 5.1 or later
- PostgreSQL 16 installed and `psql.exe` on system `PATH`
  - Download from [postgresql.org](https://www.postgresql.org/download/windows/)
  - During installation, choose "Command Line Tools" to get `psql.exe`
  - Add the PostgreSQL `bin` folder to system `PATH` (for example `C:\Program Files\PostgreSQL\16\bin`)
- Administrator elevation (the installer must run as Administrator)

## 1. Build or download release binaries

### Option A: Build from source (recommended for verification)

```powershell
# From repository root
powershell -ExecutionPolicy Bypass -File .\scripts\build-release.ps1
```

This produces binaries in `dist\release\windows-amd64\`:
- `ruru-server.exe`
- `ruru-agent.exe`
- `ruru-agent-updater.exe`
- `ruru-tray.exe`
- `ruru-setup.exe`

And builds the console to `console\dist\`.

### Option B: Download from GitHub Releases

Download the `windows-amd64` archive from the latest release, extract it, and place the binaries in a known location.

## 2. Run the server installer

Open PowerShell as **Administrator** and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\packaging\windows\install-server.ps1
```

### What the installer does

1. **Copies binaries** to `C:\Program Files\Ruru\Server\`
2. **Creates data directory** `C:\ProgramData\Ruru\Server\` with NTFS ACLs restricted to SYSTEM and Administrators
3. **Initializes PostgreSQL** (unless `-SkipDatabaseInit`):
   - Creates roles `ruru_owner` (migrations) and `ruru_app` (application, `NOSUPERUSER NOBYPASSRLS`)
   - Creates database `ruru` owned by `ruru_owner`
   - Runs all migrations from `server\migrations\`
   - Writes connection string to `C:\ProgramData\Ruru\Server\server.env` (never echoed to stdout)
4. **Generates master key** at `C:\ProgramData\Ruru\Keys\master.key` (256 bit, outside DataDir, ACL restricted)
5. **Configures Windows Firewall** per ADR-030:
   - TCP 8443 inbound for agent mTLS (all profiles: Domain, Private, Public)
   - TCP 9443 inbound for Console (LocalSubnet only, Private/Domain profiles only — never Public)
6. **Installs and starts** the `RuruServer` Windows service
7. **Trusts the Console CA** in `LocalMachine\Root` so Chrome, Edge, and Firefox trust `https://localhost:9443` without warnings
8. **Enables Firefox enterprise root trust** if Firefox is installed

### Installer parameters

| Parameter | Default | Description |
|-----------|---------|-------------|
| `-ServerBinary` | `dist\release\windows-amd64\ruru-server.exe` | Path to server binary |
| `-ConsoleDistDir` | `console\dist` | Path to built console assets |
| `-InstallDir` | `C:\Program Files\Ruru\Server` | Binary install directory |
| `-DataDir` | `C:\ProgramData\Ruru\Server` | Data directory |
| `-ConsoleMode` | `localhost` or `lan` | `localhost` (127.0.0.1 only) or `lan` (0.0.0.0 on Private/Domain) |
| `-ConsoleHostname` | Computer name | Hostname for LAN console access (required for passkeys on LAN) |
| `-ConsoleBindAddr` | `127.0.0.1:9443` | Console bind address |
| `-AgentBindAddr` | `:8443` | Agent gateway bind address |
| `-SkipDatabaseInit` | false | Skip PostgreSQL init if `RURU_DATABASE_DSN` already configured |
| `-PostgresHost` | `127.0.0.1` | PostgreSQL host |
| `-PostgresPort` | `5432` | PostgreSQL port |
| `-PostgresSuperUser` | `postgres` | PostgreSQL superuser for bootstrap |

### Example: LAN console access

```powershell
powershell -ExecutionPolicy Bypass -File .\packaging\windows\install-server.ps1 -ConsoleMode lan
```

The installer will prompt for a computer name (used for passkey origin). Press Enter to use the system computer name, or type a LAN hostname like `ruru.office.lan`.

### Example: Custom PostgreSQL

```powershell
powershell -ExecutionPolicy Bypass -File .\packaging\windows\install-server.ps1 -PostgresHost 192.168.10.50 -PostgresSuperUser postgres
```

## 3. Complete setup in the console

Open the console URL printed by the installer:
- Local: `https://localhost:9443`
- LAN: `https://<ConsoleHostname>:9443`

### Setup wizard steps

1. **Language and time zone**
2. **Create owner account**: email, strong password, then register a passkey or authenticator app (cannot be skipped)
3. **Server address check**: the wizard tests whether agents can reach the address it will put in installers
4. **Create first Client**: name, country, contact email
5. **Optional**: upload a licence file (Business or Provider edition). Without it, Community modules are available.
6. **Finish**: Dashboard opens with a 3 step checklist: Add devices, Choose protection, Connect email

The wizard is only reachable from the local machine or with a one time setup code printed in the server log.

## 4. Configure server addresses for remote agents

If you manage devices outside your office LAN:

1. In the console, go to **Settings → Server addresses**
2. Set **Public DNS name** (for example `ruru.example.com`)
3. Set **Public agent port** (default `8443`, or `443` if you forward external 443 to internal 8443)
4. Click **Save server addresses** and approve with your owner passkey
5. Click **Test reachability** to confirm the server answers with its own pinned Ruru CA certificate

### Important notes

- **Use a DNS name, not a bare IP.** If your public IP ever changes, updating DNS keeps all remote agents connected.
- **Do not put an HTTP/HTTPS terminating proxy in front of port 8443.** Cloudflare orange cloud proxy, Azure Application Gateway (HTTP mode), and standard nginx `http {}` blocks terminate TLS and break agent mutual TLS pinning. Always use TCP passthrough (`stream` / `mode tcp`) or direct port forwarding.
- **CGNAT warning.** If your ISP uses Carrier Grade NAT (router WAN IP in `100.64.0.0/10` or differs from your public IP), port forwarding will not work. Use a VPS, Azure VM, or a WireGuard/Tailscale tunnel (see [home-lab.md](home-lab.md)).

## 5. Add devices

In the console, open the Client and choose **Add devices**. Create an install command for Windows or Linux, then run it on each computer as instructed. The command is limited by its configured maximum device count and expiry.

On Windows, approve the administrator prompt. On Linux, run the command with the required elevated permissions.

## 6. Verify the installation

1. Open the console and confirm the Dashboard loads
2. Go to **Settings → Server addresses** and click **Test reachability**
3. Install the agent on a test device and confirm it appears in the console under the Client
4. Run a quick scan from the console to verify Defender management works

## Troubleshooting

| Issue | Resolution |
|-------|------------|
| `psql.exe not found` | Add PostgreSQL `bin` to system `PATH` and reopen PowerShell as Administrator |
| Port 8443 already in use | Re-run with `-AgentBindAddr ':8444'` (or another free port) |
| Console not accessible on LAN | Ensure network profile is Private or Domain (not Public). Run `Set-NetConnectionProfile -InterfaceAlias '<name>' -NetworkCategory Private` |
| Firefox shows certificate warning | Restart Firefox after install. Enterprise root trust is enabled automatically. |
| Database initialization fails | Check PostgreSQL service is running. Verify superuser credentials. Use `-SkipDatabaseInit` if DSN already configured. |
| Service fails to start | Check Windows Event Viewer → Applications → RuruServer. Common cause: port conflict or missing `server.env`. |

## Uninstall

To remove the server completely:

```powershell
powershell -ExecutionPolicy Bypass -File .\packaging\windows\uninstall-server.ps1
```

This stops and removes the service, deletes binaries and data directories, and removes firewall rules. The PostgreSQL database and roles are left intact (drop manually if needed).