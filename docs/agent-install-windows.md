# Agent Install — Windows

This guide covers installing the Ruru Agent on Windows 10, Windows 11, Windows Server 2016, 2019, and 2022.

## Prerequisites

- Windows 10 1809 or later, Windows Server 2016 or later
- Network access to the Ruru Server agent port (default TCP 8443)
- Administrator elevation (required to install the service)

## 1. Create an install command in the console

1. In the Ruru Console, open the **Client** you want to add the device to.
2. Go to **Devices → Add devices**.
3. Choose **Windows** as the OS.
4. Select a **Device group** (for example `Laptops` or `Servers`).
5. Set **Maximum devices** (limits how many times this command can be used).
6. Set **Expiry** (default 7 days).
7. Click **Create install command**.
8. Copy the generated PowerShell command.

The command looks like:

```powershell
powershell -ExecutionPolicy Bypass -Command "& { $i = irm 'https://ruru.example.com:8443/agent/v1/install/abc123...'; iex $i }"
```

## 2. Run the command on the target device

Open **PowerShell as Administrator** on the target Windows device and paste the command.

### What happens

1. The command downloads a small bootstrap script from the server.
2. The script downloads the `ruru-agent.exe`, `ruru-agent-updater.exe`, and `ruru-tray.exe` binaries for Windows.
3. It creates an enrollment request with the installation token.
4. The agent generates its own ECDSA P-256 key pair (private key stored in Windows CNG with TPM 2.0 backing where available).
5. The server verifies the token, issues a device certificate, and records the device.
5. The agent installs as a Windows service (`RuruAgent`) running as SYSTEM.
6. The agent updater installs as a Windows service (`RuruAgentUpdater`) running as SYSTEM.
7. The system tray app (`ruru-tray.exe`) is registered to start for each logged in user.
8. Windows Firewall rules are created for outbound mTLS to the server.
9. The agent connects to the server over mutual TLS and begins reporting.

### Expected output

```
Downloading agent bundle...
Enrolling with server...
Device enrolled: DESKTOP-ABC123
Installing services...
RuruAgent service installed and started.
RuruAgentUpdater service installed and started.
Tray app registered.
Done.
```

## 3. Verify in the console

1. Refresh the **Devices** page in the console.
2. The new device should appear under the selected Client and group within seconds.
3. Click the device to see inventory, security score, and protection status.

## 4. Alternative: MSI installer (for Intune, Group Policy, or scripted deployment)

The console also provides an **MSI download** link for the same install command. The MSI contains:
- `ruru-agent.exe`
- `ruru-agent-updater.exe`
- `ruru-tray.exe`
- Server address, CA fingerprint, and enrollment token embedded

### Deploy via Intune

1. In the console, click **Download MSI** for the install command.
2. In Microsoft Intune, create a **Line-of-business app** with the MSI.
3. Assign to the desired device groups.
4. Intune installs the MSI as SYSTEM; the agent enrolls automatically.

### Deploy via Group Policy

1. Place the MSI on a network share accessible by target computers.
2. Create a GPO: **Computer Configuration → Policies → Software Settings → Software Installation → New → Package**.
3. Select the MSI, choose **Assigned**.
4. Link GPO to the target OU.
5. On next reboot (or `gpupdate /force`), the MSI installs and the agent enrolls.

### Silent install from command line

```cmd
msiexec /i ruru-agent-<token>.msi /qn /l*v install.log
```

## 5. What the agent does on Windows

| Component | Runs as | Purpose |
|-----------|---------|---------|
| `ruru-agent` | SYSTEM | Telemetry, Defender management, posture checks, signed command execution |
| `ruru-agent-updater` | SYSTEM | Verifies and installs signed agent updates; rollback on failure |
| `ruru-tray` | Logged in user | Read only status indicator (score, last check in, protection modules) |

### Protection modules (enabled by admin policy)

- **Antivirus**: Manages Microsoft Defender (real time, cloud, behaviour monitoring, scans, updates)
- **Security score**: Runs posture checks from YAML catalogue
- **EDR**: ETW telemetry, RES events, RDL rules
- **USB control**: Windows removable storage policies
- **Firewall**: Windows Firewall rules by program, port, address
- **Web protection**: Local DNS filter (`ruru-dns`) on 127.0.0.53
- **Patching**: Windows Update Agent API, winget for third party apps

## 6. Uninstall

Uninstall requires an **uninstall token** issued by the server for that specific device (prevents unauthorized removal).

### From the console

1. Go to the device page.
2. Click **Uninstall agent**.
3. Approve with passkey (owner or Client admin).
4. The server issues a one time uninstall token.
5. Run the provided command on the device as Administrator.

### Manually (if server unreachable)

If the server is unreachable, a local administrator can run:

```powershell
# Stop services
Stop-Service -Name RuruAgent, RuruAgentUpdater -Force
sc.exe delete RuruAgent
sc.exe delete RuruAgentUpdater

# Remove files
Remove-Item -Recurse -Force "C:\Program Files\Ruru\Agent"
Remove-Item -Recurse -Force "C:\ProgramData\Ruru\Agent"

# Remove firewall rules
Remove-NetFirewallRule -DisplayName "Ruru Agent*"

# Remove tray app registration
# (Per user: remove from HKCU:\Software\Microsoft\Windows\CurrentVersion\Run)
```

**Note:** Without the server uninstall token, the agent will re install itself on next boot via the updater watchdog. Always use the console uninstall flow when possible.

## 7. Troubleshooting

| Issue | Resolution |
|-------|------------|
| `Access denied` running install command | Open PowerShell as **Administrator** (right click → Run as Administrator). |
| `irm` fails / TLS error | Ensure the device can reach the server on TCP 8443. Check firewall, proxy, DNS. |
| `Token expired` or `Token already used` | Create a new install command in the console. Tokens are single use (or limited by max devices) and expire. |
| Agent service won't start | Check Windows Event Viewer → Applications → RuruAgent. Common: port 8443 blocked, server CA fingerprint mismatch, token invalid. |
| Device doesn't appear in console | Check agent logs: `C:\ProgramData\Ruru\Agent\logs\agent.log`. Verify server `Test reachability` passes. |
| Defender not managed | Ensure Tamper Protection is off during initial setup, or follow the guided steps in the console to approve Defender changes in Windows Security. |
| Tray app not showing | Sign out and back in, or run `C:\Program Files\Ruru\Agent\ruru-tray.exe` manually. |

## 8. File locations

| Purpose | Path |
|---------|------|
| Agent binary | `C:\Program Files\Ruru\Agent\ruru-agent.exe` |
| Updater binary | `C:\Program Files\Ruru\Agent\ruru-agent-updater.exe` |
| Tray binary | `C:\Program Files\Ruru\Agent\ruru-tray.exe` |
| Data directory | `C:\ProgramData\Ruru\Agent\` |
| Logs | `C:\ProgramData\Ruru\Agent\logs\` |
| SQLite database | `C:\ProgramData\Ruru\Agent\agent.db` |
| Agent identity key | Windows CNG (TPM backed), `Microsoft Software Key Storage Provider` |
| Enrollment certificate | Windows Certificate Store (`MY` store, SYSTEM context) |