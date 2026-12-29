# Agent Install — macOS

This guide covers installing the Ruru Agent on macOS 13 (Ventura) and later.

## Status

**macOS agent enrollment is a Beta feature**, off by default. The installation Owner enables it in **Settings → Mac agent**.

The current build provides:
- Inventory (hardware, OS, software, users, disks, network)
- Security posture checks (FileVault, Firewall, Gatekeeper, XProtect, SIP, automatic updates)
- Patch status via `softwareupdate`
- Read only system tray style menu bar app

**Not yet available:**
- Full EDR telemetry (requires Apple's Endpoint Security entitlement)
- USB control (requires MDM profiles)
- Firewall management (requires MDM or user approval)
- Web protection (DNS filter)
- Signed command execution beyond basic inventory refresh

Distribution requires an Apple Developer ID and notarization (Apple Developer Program, 99 USD/year; nonprofits can request a fee waiver).

## Prerequisites

- macOS 13 (Ventura) or later
- Apple Silicon (M-series) or Intel Mac
- Network access to the Ruru Server agent port (default TCP 8443)
- Administrator account (for initial install)

## 1. Create an install command in the console

1. In the Ruru Console, open the **Client** you want to add the device to.
2. Go to **Devices → Add devices**.
3. Choose **macOS** as the OS.
4. Select a **Device group**.
5. Set **Maximum devices** and **Expiry**.
6. Click **Create install command**.
7. Copy the generated command.

The command looks like:

```bash
curl -fsSL https://ruru.example.com:8443/agent/v1/install/abc123... | sudo bash
```

## 2. Run the command on the target Mac

Open **Terminal** and run the command with `sudo`:

```bash
curl -fsSL https://ruru.example.com:8443/agent/v1/install/abc123... | sudo bash
```

Enter your administrator password when prompted.

### What happens

1. The script downloads the macOS agent bundle (universal binary for Apple Silicon and Intel).
2. It verifies the SHA-256 checksum and Apple notarization ticket.
3. The agent generates its own ECDSA P-256 key pair (private key stored in macOS Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`).
4. The server verifies the token, issues a device certificate, and records the device.
5. The agent installs as a LaunchDaemon (`com.ruru.agent`) running as root.
6. The agent updater installs as a LaunchDaemon (`com.ruru.agent-updater`) running as root.
7. The menu bar app (`Ruru`) is installed to `/Applications/Ruru.app` and registered as a Login Item for the current user.
8. The agent connects to the server over mutual TLS and begins reporting.

### Expected output

```
[1/5] Downloading agent bundle (universal)...
[2/5] Verifying checksum and notarization...
[3/5] Enrolling with server...
Device enrolled: MacBook-Pro-User
[4/5] Installing LaunchDaemons...
[5/5] Starting services...
com.ruru.agent: started
com.ruru.agent-updater: started
Menu bar app registered.
Done.
```

### Gatekeeper prompt

On first run, macOS may show: `"Ruru" cannot be opened because the developer cannot be verified.`

If you downloaded a notarized build from the official console, this should not happen. If it does:
1. Open **System Settings → Privacy & Security**
2. Click **Open Anyway** next to the Ruru message
3. Re-run the install command

## 3. Verify in the console

1. Refresh the **Devices** page in the console.
2. The new device should appear under the selected Client and group within seconds.
3. Click the device to see inventory, security score, and protection status.

## 4. Alternative: PKG installer (for MDM deployment)

The console provides a **PKG download** link for the same install command.

### Deploy via MDM (Jamf, Kandji, Mosyle, etc.)

1. In the console, click **Download PKG** for the install command.
2. Upload the PKG to your MDM.
3. Deploy to target Macs.
4. The PKG runs the same enrollment flow automatically.

### Manual PKG install

```bash
# Download
curl -fsSL -o ruru-agent.pkg "https://ruru.example.com:8443/agent/v1/install/abc123.../pkg"

# Install
sudo installer -pkg ruru-agent.pkg -target /
```

## 5. What the agent does on macOS

| Component | Runs as | Purpose |
|-----------|---------|---------|
| `ruru-agent` (LaunchDaemon) | root | Inventory, posture checks, patch status, signed command execution |
| `ruru-agent-updater` (LaunchDaemon) | root | Verifies and installs signed agent updates; rollback on failure |
| `Ruru.app` (Menu bar) | Logged in user | Read only status: security score, last check in, protection modules |

### Protection modules (current)

- **Inventory**: Hardware, OS version, installed software (via `system_profiler` and `pkgutil`), users, disks, network interfaces, listening ports
- **Security score**: Posture checks for FileVault, Firewall, Gatekeeper, XProtect, SIP, automatic updates, password policy, screen lock
- **Patching**: `softwareupdate` status, missing updates with severity

### Protection modules (planned, require Apple entitlements/MDM)

- **EDR**: Endpoint Security framework (process exec, file ops, network) — needs Apple approval
- **USB control**: MDM profile to restrict removable media
- **Firewall**: `socketfilterfw` management — needs user approval or MDM
- **Web protection**: DNS filter via Network Extension — needs entitlement

## 6. Uninstall

Uninstall requires an **uninstall token** issued by the server for that specific device.

### From the console

1. Go to the device page.
2. Click **Uninstall agent**.
3. Approve with passkey (owner or Client admin).
4. The server issues a one time uninstall token.
5. Run the provided command on the device with `sudo`.

### Manually (if server unreachable)

```bash
# Stop and unload LaunchDaemons
sudo launchctl bootout system /Library/LaunchDaemons/com.ruru.agent.plist
sudo launchctl bootout system /Library/LaunchDaemons/com.ruru.agent-updater.plist

# Remove LaunchDaemon plists
sudo rm /Library/LaunchDaemons/com.ruru.agent.plist
sudo rm /Library/LaunchDaemons/com.ruru.agent-updater.plist

# Remove binaries and data
sudo rm -rf /usr/local/ruru
sudo rm -rf /Library/Application\ Support/Ruru
sudo rm -rf /var/log/ruru

# Remove menu bar app
sudo rm -rf /Applications/Ruru.app

# Remove login item (per user)
# System Settings → General → Login Items → Ruru → Remove
```

**Note:** Without the server uninstall token, the agent updater watchdog may reinstall the agent. Always use the console uninstall flow when possible.

## 7. Troubleshooting

| Issue | Resolution |
|-------|------------|
| `curl: (60) SSL certificate problem` | Verify `Test reachability` in console passes. The install script uses the server's pinned CA. |
| `Token expired` or `Token already used` | Create a new install command in the console. |
| Service won't start | Check logs: `log show --predicate 'subsystem == "com.ruru.agent"' --last 1h`. Common: CA fingerprint mismatch, token invalid, network blocked. |
| Device doesn't appear in console | Check agent logs. Verify server `Test reachability` passes. |
| `Ruru.app` not in menu bar | Open `/Applications/Ruru.app` manually once. Check Login Items in System Settings. |
| Gatekeeper blocks install | Ensure build is notarized. Use `xattr -d com.apple.quarantine /Applications/Ruru.app` if needed. |
| Keychain access prompt | Approve Keychain access for `ruru-agent` when prompted. The agent stores its identity key in the System Keychain. |

## 8. File locations

| Purpose | Path |
|---------|------|
| Agent binary | `/usr/local/ruru/bin/ruru-agent` |
| Updater binary | `/usr/local/ruru/bin/ruru-agent-updater` |
| Menu bar app | `/Applications/Ruru.app` |
| Config directory | `/Library/Application Support/Ruru/agent/` |
| Identity key | macOS System Keychain (non exportable, `kSecAttrTokenID` = Secure Enclave where available) |
| Enrollment certificate | `/Library/Application Support/Ruru/agent/cert.pem` |
| CA fingerprint | `/Library/Application Support/Ruru/agent/ca-fingerprint.txt` |
| Data directory | `/Library/Application Support/Ruru/agent/data/` |
| Logs | `/var/log/ruru/agent/` |
| SQLite database | `/Library/Application Support/Ruru/agent/data/agent.db` |
| LaunchDaemons | `/Library/LaunchDaemons/com.ruru.agent.plist`, `/Library/LaunchDaemons/com.ruru.agent-updater.plist` |

## 9. Service management

```bash
# Status
sudo launchctl list | grep ruru

# Logs
log show --predicate 'subsystem == "com.ruru.agent"' --last 1h
log show --predicate 'subsystem == "com.ruru.agent-updater"' --last 1h

# Restart
sudo launchctl kickstart -k system/com.ruru.agent
sudo launchctl kickstart -k system/com.ruru.agent-updater

# Stop
sudo launchctl bootout system /Library/LaunchDaemons/com.ruru.agent.plist
sudo launchctl bootout system /Library/LaunchDaemons/com.ruru.agent-updater.plist
```

## 10. Apple Silicon vs Intel

The agent binary is a universal binary (arm64 + x86_64). It runs natively on both Apple Silicon and Intel Macs.

On Apple Silicon, the agent uses the Secure Enclave for key storage where available (via `kSecAttrTokenID`).

## 11. Distribution requirements

To distribute the macOS agent outside your organization:
1. Enroll in the Apple Developer Program (99 USD/year).
2. Create a Developer ID Application certificate.
3. Sign the agent, updater, and menu bar app with `codesign --sign "Developer ID Application: Your Name" --options runtime`.
4. Notarize with `xcrun notarytool submit --apple-id <id> --team-id <team> --password <app-specific-password>`.
5. Staple the notarization ticket with `xcrun stapler staple`.

The Ruru project does not provide pre-signed macOS binaries in the open source repository. Each organization must sign and notarize their own builds, or use the Ruru Cloud hosted edition (planned).