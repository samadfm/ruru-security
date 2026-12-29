# Agent Install — Linux

This guide covers installing the Ruru Agent on Ubuntu 22.04+, Debian 11+, RHEL 8/9, Rocky Linux, AlmaLinux, and Fedora.

## Prerequisites

- Linux distribution with systemd
- Kernel 5.10 or later (for eBPF telemetry in later phases)
- Network access to the Ruru Server agent port (default TCP 8443)
- Root access (sudo)

## 1. Create an install command in the console

1. In the Ruru Console, open the **Client** you want to add the device to.
2. Go to **Devices → Add devices**.
3. Choose **Linux** as the OS.
4. Select a **Device group** (for example `Linux Servers` or `Workstations`).
5. Set **Maximum devices** and **Expiry** (default 7 days).
6. Click **Create install command**.
7. Copy the generated command.

The command looks like:

```bash
curl -fsSL https://ruru.example.com:8443/agent/v1/install/abc123... | sudo bash
```

## 2. Run the command on the target device

Run the command as root (or with sudo) on the target Linux device:

```bash
curl -fsSL https://ruru.example.com:8443/agent/v1/install/abc123... | sudo bash
```

### What happens

1. The script downloads the agent bundle (`ruru-agent`, `ruru-agent-updater`) for the detected architecture (amd64 or arm64).
2. It verifies the SHA-256 checksum against the server's manifest.
3. The agent generates its own ECDSA P-256 key pair (private key stored in `/etc/ruru/agent/identity.key` with 0600 permissions).
4. The server verifies the token, issues a device certificate, and records the device.
5. The agent installs as a systemd service (`ruru-agent.service`) running as root.
6. The agent updater installs as a systemd service (`ruru-agent-updater.service`) running as root.
7. The agent connects to the server over mutual TLS and begins reporting.

### Expected output

```
[1/5] Downloading agent bundle (linux-amd64)...
[2/5] Verifying checksum...
[3/5] Enrolling with server...
Device enrolled: ubuntu-server-01
[4/5] Installing systemd services...
[5/5] Starting services...
ruru-agent.service: active (running)
ruru-agent-updater.service: active (running)
Done.
```

## 3. Verify in the console

1. Refresh the **Devices** page in the console.
2. The new device should appear under the selected Client and group within seconds.
3. Click the device to see inventory, security score, and protection status.

## 4. Alternative: DEB / RPM packages (for APT / DNF / Zypper repositories)

The console provides **DEB** and **RPM** download links for the same install command.

### DEB (Ubuntu, Debian)

```bash
# Download the .deb
curl -fsSL -o ruru-agent.deb "https://ruru.example.com:8443/agent/v1/install/abc123.../deb"

# Install
sudo apt install ./ruru-agent.deb
```

The DEB package:
- Installs binaries to `/usr/bin/`
- Creates `/etc/ruru/agent/` with server address, CA fingerprint, token
- Installs systemd units
- Runs postinst script to enroll and start services

### RPM (RHEL, Rocky, AlmaLinux, Fedora)

```bash
# Download the .rpm
curl -fsSL -o ruru-agent.rpm "https://ruru.example.com:8443/agent/v1/install/abc123.../rpm"

# Install
sudo dnf install ./ruru-agent.rpm
# or
sudo yum install ./ruru-agent.rpm
# or
sudo zypper install ./ruru-agent.rpm
```

### Automated repository (for fleet management)

For large fleets, host the DEB/RPM packages in your own APT/DNF repository and use your standard configuration management (Ansible, Puppet, Chef, Salt) to deploy.

## 5. What the agent does on Linux

| Component | Runs as | Purpose |
|-----------|---------|---------|
| `ruru-agent` | root | Telemetry, posture checks, ClamAV/YARA scanning (later), signed command execution |
| `ruru-agent-updater` | root | Verifies and installs signed agent updates; rollback on failure |

### Protection modules (enabled by admin policy)

- **Security score**: Runs posture checks from YAML catalogue
- **EDR**: eBPF telemetry, RES events, RDL rules (Phase 2)
- **Firewall**: nftables/iptables rules by program, port, address
- **Web protection**: Local DNS filter (`ruru-dns`) on 127.0.0.53
- **Patching**: apt, dnf, zypper with rings and schedules
- **Inventory**: Hardware, software, services, startup items, network

## 6. Uninstall

Uninstall requires an **uninstall token** issued by the server for that specific device.

### From the console

1. Go to the device page.
2. Click **Uninstall agent**.
3. Approve with passkey (owner or Client admin).
4. The server issues a one time uninstall token.
5. Run the provided command on the device as root.

### Manually (if server unreachable)

```bash
# Stop and disable services
sudo systemctl stop ruru-agent ruru-agent-updater
sudo systemctl disable ruru-agent ruru-agent-updater

# Remove systemd units
sudo rm /etc/systemd/system/ruru-agent.service
sudo rm /etc/systemd/system/ruru-agent-updater.service
sudo systemctl daemon-reload

# Remove binaries and data
sudo rm -rf /usr/bin/ruru-agent /usr/bin/ruru-agent-updater
sudo rm -rf /etc/ruru/agent
sudo rm -rf /var/lib/ruru/agent
sudo rm -rf /var/log/ruru/agent

# Remove user/group (if no other Ruru packages)
sudo userdel ruru 2>/dev/null || true
sudo groupdel ruru 2>/dev/null || true
```

**Note:** Without the server uninstall token, the agent updater watchdog may reinstall the agent. Always use the console uninstall flow when possible.

## 7. Troubleshooting

| Issue | Resolution |
|-------|------------|
| `curl: (60) SSL certificate problem` | The install script uses the server's pinned CA. If you get this, the server's TLS cert may not match the pinned CA. Verify `Test reachability` in console passes. |
| `Token expired` or `Token already used` | Create a new install command in the console. |
| Service fails to start | Check logs: `sudo journalctl -u ruru-agent -f`. Common: port 8443 blocked, CA fingerprint mismatch, token invalid. |
| Device doesn't appear in console | Check agent logs: `sudo journalctl -u ruru-agent -f`. Verify server `Test reachability` passes. |
| `Permission denied` on identity.key | Ensure `/etc/ruru/agent/identity.key` is 0600 owned by root:root. |
| eBPF not available | Kernel < 5.10 or eBPF disabled. Posture checks still work; EDR telemetry limited. |

## 8. File locations

| Purpose | Path |
|---------|------|
| Agent binary | `/usr/bin/ruru-agent` |
| Updater binary | `/usr/bin/ruru-agent-updater` |
| Config directory | `/etc/ruru/agent/` |
| Identity key | `/etc/ruru/agent/identity.key` (0600, root:root) |
| Enrollment certificate | `/etc/ruru/agent/cert.pem` |
| CA fingerprint | `/etc/ruru/agent/ca-fingerprint.txt` |
| Data directory | `/var/lib/ruru/agent/` |
| Logs | `/var/log/ruru/agent/` |
| SQLite database | `/var/lib/ruru/agent/agent.db` |
| Systemd units | `/etc/systemd/system/ruru-agent.service`, `/etc/systemd/system/ruru-agent-updater.service` |

## 9. Service management

```bash
# Status
sudo systemctl status ruru-agent
sudo systemctl status ruru-agent-updater

# Logs
sudo journalctl -u ruru-agent -f
sudo journalctl -u ruru-agent-updater -f

# Restart
sudo systemctl restart ruru-agent
sudo systemctl restart ruru-agent-updater

# Stop
sudo systemctl stop ruru-agent
sudo systemctl stop ruru-agent-updater
```

## 10. Hardening notes

- The agent runs as root because it needs to manage firewall, install packages, and collect system inventory.
- The agent identity key is stored in a 0600 file. On systems with TPM 2.0, future versions will use `tpm2-tss` for hardware backed keys.
- The agent only makes outbound mTLS connections to the server. No listening ports.
- All configuration comes from the server via signed policies. No local config files to edit.