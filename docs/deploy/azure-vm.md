# Deploying Ruru Server on a Microsoft Azure VM

Use this guide to host Ruru Server on an Azure VM so all clients connect over the internet while the Admin Console stays private.

## 1. Provision the VM

- **Image:** Ubuntu 24.04 LTS (or Windows Server 2022)
- **Size:** `Standard_B2s` (2 vCPU, 4 GiB RAM) is plenty for small to medium MSP fleets.
- **Public IP:** Static Standard SKU Public IPv4.
- **DNS:** Create an **A** record (`ruru.example.com`) pointing to the VM Static Public IP.

## 2. Configure the Network Security Group (NSG)

Allow **only** the agent port from the internet:

| Priority | Name | Port | Protocol | Source | Action |
|---|---|---|---|---|---|
| 100 | `AllowRuruAgents` | `8443` (or `443`) | TCP | `Any` | Allow |

Do **not** open port `9443` (Console) or `5432` (PostgreSQL) to `Any` in the NSG.

### How to reach the Console safely

Choose 1 of these options:

- **Option A (recommended): WireGuard / Tailscale / Azure VPN Gateway.** Connect your admin laptop to the VNet and browse to `https://<vm-private-ip>:9443`.
- **Option B: Azure Bastion or SSH local port forward.** Tunnel port `9443` on demand:
  ```bash
  ssh -L 9443:127.0.0.1:9443 azureuser@<vm-public-ip>
  ```
  Then open `https://localhost:9443` in your browser.
- **Option C: Public Console behind Caddy HTTPS.** See [reverse-proxy.md](reverse-proxy.md) for the 6-line `Caddyfile` and `RURU_TRUSTED_PROXIES` setup.

## 3. Install and start Ruru Server (Ubuntu 24.04)

Clone the repository and run the installer:

```bash
# Clone or copy repository to the VM
git clone https://github.com/ruru-security/ruru.git
cd ruru

# Build release binaries (or download from GitHub Releases)
powershell -ExecutionPolicy Bypass -File ./scripts/build-release.ps1

# Run the installer with your public DNS name
sudo ./packaging/linux/install-server.sh --public-name ruru.example.com
```

The installer:
- Installs PostgreSQL 16 (via official PGDG repository)
- Creates dedicated `ruru` system user
- Sets up `/var/lib/ruru/server`, `/etc/ruru`, systemd service
- Initializes database and runs migrations
- Starts `ruru-server.service`

### If you want agents to connect on public port 443

While `ruru-server` binds `8443`, use either:
- An Azure Load Balancer NAT rule (public `443` -> backend `8443`), or
- A local TCP passthrough proxy (see [reverse-proxy.md](reverse-proxy.md)).

**Do not use Azure Application Gateway (HTTP/HTTPS mode)** in front of the agent port `8443`. Application Gateway terminates TLS and breaks Ruru's pinned mutual TLS 1.3 handshake.

### Windows Server 2022 on Azure

For Windows, use the Windows installer:

```powershell
# In elevated PowerShell
powershell -ExecutionPolicy Bypass -File .\packaging\windows\install-server.ps1 -ConsoleMode lan -ConsoleHostname ruru.example.com
```

Then configure NSG to allow TCP 8443, and set the public DNS name in the console.

## 4. Configure Server addresses

1. Open the Console (via SSH tunnel, VPN, or Bastion) and go to **Settings → Server addresses**.
2. Set **Public DNS name** to `ruru.example.com` and **Public agent port** to `8443` (or `443`).
3. Click **Save server addresses** and approve with your owner passkey.
4. Click **Test reachability** to verify the live TLS 1.3 handshake against your Ruru CA.

## 5. Add devices

In the console, open the Client, choose **Add devices**, create an install command for Windows or Linux, and run it on each device.