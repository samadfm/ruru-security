# Install Ruru Server on Ubuntu 24.04 LTS or Debian 12

This guide covers installing Ruru Server on Ubuntu 24.04 LTS (Noble) or Debian 12 (Bookworm) using the provided shell installer.

## Prerequisites

- Ubuntu 24.04 LTS or Debian 12 (64 bit)
- Root access (sudo)
- Static public IPv4 address and DNS A record (for remote agent access)
- At least 2 vCPU, 4 GiB RAM (recommended for small to medium fleets)

## 1. Build or download release binaries

### Option A: Build from source (recommended for verification)

On a build machine (can be the same server):

```bash
# Install Go and Node.js
# From repository root
powershell -ExecutionPolicy Bypass -File ./scripts/build-release.ps1
```

This produces binaries in `dist/release/linux-amd64/` (or `linux-arm64/`):
- `ruru-server`
- `ruru-agent`
- `ruru-agent-updater`

And builds the console to `console/dist/`.

### Option B: Download from GitHub Releases

Download the `linux-amd64` (or `linux-arm64`) archive from the latest release, extract it, and place the binaries in a known location.

## 2. Run the server installer

Copy the repository to the server (or clone it), then run as root:

```bash
sudo ./packaging/linux/install-server.sh
```

### What the installer does

1. **Detects OS and architecture** (Ubuntu 24.04 / Debian 12, amd64 / arm64)
2. **Installs PostgreSQL 16**:
   - Ubuntu 24.04: uses distro packages
   - Debian 12: adds official PGDG repository for PostgreSQL 16
3. **Creates dedicated `ruru` system user** (no login, no home directory)
4. **Creates directories** with strict permissions:
   - `/var/lib/ruru/server` (0700, owned by ruru:ruru)
   - `/var/lib/ruru/server/console` (0750)
   - `/var/lib/ruru/server/releases` (0750)
   - `/etc/ruru` (0750, root:ruru)
   - `/etc/ruru/keys` (0700, root:root)
5. **Installs binaries** to `/usr/bin/ruru-server`
6. **Copies console assets** to `/var/lib/ruru/server/console/`
7. **Copies release bundles** to `/var/lib/ruru/server/releases/`
8. **Initializes PostgreSQL** (unless `--skip-db-init`):
   - Creates roles `ruru_owner` and `ruru_app` (`NOSUPERUSER NOBYPASSRLS`)
   - Creates database `ruru` owned by `ruru_owner`
   - Runs all migrations from `server/migrations/`
9. **Generates master key** at `/etc/ruru/keys/master.key` (256 bit, 0600, root:root)
10. **Writes environment file** `/etc/ruru/server.env` (0600, ruru:ruru)
11. **Installs systemd unit** from `packaging/linux/ruru-server.service`
12. **Enables and starts** `ruru-server.service`

### Installer options

```bash
sudo ./packaging/linux/install-server.sh [options]

Options:
  --public-name <host>     Public DNS name (or static IP) added to RURU_TLS_HOSTS
  --agent-addr <addr>      Agent gateway bind address (default: :8443)
  --console-addr <addr>    Console bind address (default: 127.0.0.1:9443)
  --release-dir <dir>      Directory containing linux-<arch>/ruru-server
  --console-dir <dir>      Directory containing built console dist/
  --skip-db-init           Skip PostgreSQL 16 installation and database initialization
  -h, --help               Show this help text
```

### Example: With public DNS name

```bash
sudo ./packaging/linux/install-server.sh --public-name ruru.example.com
```

### Example: Custom bind addresses

```bash
sudo ./packaging/linux/install-server.sh \
  --agent-addr :8443 \
  --console-addr 127.0.0.1:9443 \
  --public-name ruru.example.com
```

### Example: Using pre-built binaries elsewhere

```bash
sudo ./packaging/linux/install-server.sh \
  --release-dir /opt/ruru-release \
  --console-dir /opt/ruru-console \
  --public-name ruru.example.com
```

## 3. Configure firewall

Allow SSH (restricted to your admin IP or VPN) and TCP 8443 for agents. Keep port 9443 (Console) and 5432 (PostgreSQL) closed to the public internet.

### UFW example

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow from <your-admin-ip> to any port 22 proto tcp
sudo ufw allow 8443/tcp
sudo ufw enable
```

### nftables example

```bash
sudo nft add table inet filter
sudo nft add chain inet filter input { type filter hook input priority 0 \; policy drop \; }
sudo nft add rule inet filter input iif lo accept
sudo nft add rule inet filter input ct state established,related accept
sudo nft add rule inet filter input ip saddr <your-admin-ip> tcp dport 22 accept
sudo nft add rule inet filter input tcp dport 8443 accept
```

## 4. Access the console

The console listens on `127.0.0.1:9443` by default (localhost only).

### Option A: SSH tunnel (recommended for admin access)

```bash
ssh -L 9443:127.0.0.1:9443 user@ruru.example.com
```

Then open `https://localhost:9443` in your browser.

### Option B: WireGuard or Tailscale

Install WireGuard or Tailscale on the server and your admin laptop. Access `https://<vpn-ip>:9443`.

### Option C: Public Console behind Caddy HTTPS

See [reverse-proxy.md](reverse-proxy.md) for the 6 line Caddyfile and `RURU_TRUSTED_PROXIES` setup.

## 5. Complete setup in the console

Open the console via your chosen access method and complete the setup wizard (same steps as Windows):
1. Language and time zone
2. Create owner account with passkey
3. Server address check
4. Create first Client
5. Optional licence file upload
6. Dashboard with 3 step checklist

## 6. Configure server addresses for remote agents

In the console, go to **Settings → Server addresses**:
1. Set **Public DNS name** to your DNS name (e.g., `ruru.example.com`)
2. Set **Public agent port** to `8443`
3. Click **Save server addresses** (owner passkey step up)
4. Click **Test reachability**

## 7. Add devices

In the console, open the Client, choose **Add devices**, create an install command for Windows or Linux, and run it on each device.

## 8. Verify the installation

1. Confirm the Dashboard loads
2. Go to **Settings → Server addresses** and click **Test reachability**
3. Install the agent on a test device and confirm it appears in the console
4. Run a quick scan from the console to verify protection works

## Systemd service details

The installed unit (`/etc/systemd/system/ruru-server.service`):

```ini
[Unit]
Description=Ruru Server
After=network.target postgresql.service
Wants=postgresql.service

[Service]
Type=exec
User=ruru
Group=ruru
EnvironmentFile=/etc/ruru/server.env
ExecStart=/usr/bin/ruru-server
Restart=always
RestartSec=5
LimitNOFILE=65536
MemoryLimit=2G
CPUQuota=200%
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
NoNewPrivileges=true
ProtectControlGroups=true
ProtectKernelModules=true
ProtectKernelTunables=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=true
LockPersonality=true
MemoryDenyWriteExecute=true
RestrictRealtime=true
RestrictSUIDSGID=true
RemoveIPC=true

[Install]
WantedBy=multi-user.target
```

### Service management

```bash
# Status
sudo systemctl status ruru-server

# Logs
sudo journalctl -u ruru-server -f

# Restart
sudo systemctl restart ruru-server

# Stop
sudo systemctl stop ruru-server
```

## Upgrading

```bash
# 1. Build or download new release binaries
# 2. Stop service
sudo systemctl stop ruru-server

# 3. Replace binary
sudo cp /path/to/new/ruru-server /usr/bin/ruru-server

# 4. Update console assets (if changed)
sudo rm -rf /var/lib/ruru/server/console/*
sudo cp -a /path/to/new/console/dist/. /var/lib/ruru/server/console/
sudo chown -R ruru:ruru /var/lib/ruru/server/console

# 5. Update release bundles (if agent updates)
sudo rm -rf /var/lib/ruru/server/releases/*
sudo cp -a /path/to/new/release/. /var/lib/ruru/server/releases/
sudo chown -R ruru:ruru /var/lib/ruru/server/releases

# 6. Run migrations (if any)
sudo -u ruru RURU_DATABASE_DSN="postgres://ruru_app:...@127.0.0.1:5432/ruru?sslmode=disable" /usr/bin/ruru-server migrate

# 7. Start service
sudo systemctl start ruru-server
```

See `packaging/linux/upgrade-server.sh` for a scripted version.

## Uninstall

```bash
sudo ./packaging/linux/uninstall-server.sh
```

This stops and disables the service, removes the binary, systemd unit, and configuration directories. The PostgreSQL database and `ruru` user are left intact (remove manually if needed).

## Troubleshooting

| Issue | Resolution |
|-------|------------|
| `Unsupported OS` | Only Ubuntu 24.04 and Debian 12 are supported. Check `/etc/os-release`. |
| `ruru-server binary not found` | Run `scripts/build-release.ps1` first, or provide `--release-dir`. |
| `Built console assets not found` | Run `npm.cmd run build` in `console/`, or provide `--console-dir`. |
| PostgreSQL fails to start | Check `sudo systemctl status postgresql`. Verify port 5432 not in use. |
| Console not accessible | Verify `RURU_CONSOLE_ADDR` in `/etc/ruru/server.env`. Check firewall. |
| Agent connection fails | Verify port 8443 open in firewall. Check `RURU_TLS_HOSTS` includes public DNS name. |
| `Test reachability` fails | Ensure public DNS resolves to server IP. Check port 8443 forwarded correctly. No HTTP proxy on agent port. |

## File locations summary

| Purpose | Path |
|---------|------|
| Server binary | `/usr/bin/ruru-server` |
| Data directory | `/var/lib/ruru/server/` |
| Console assets | `/var/lib/ruru/server/console/` |
| Release bundles | `/var/lib/ruru/server/releases/` |
| Config file | `/etc/ruru/server.env` (0600) |
| Master key | `/etc/ruru/keys/master.key` (0600) |
| Owner DSN (if created) | `/etc/ruru/keys/owner.env` (0600) |
| Systemd unit | `/etc/systemd/system/ruru-server.service` |
| PostgreSQL data | `/var/lib/postgresql/16/main/` |
| Logs | `journalctl -u ruru-server` |