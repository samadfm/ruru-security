# Deploying Ruru Server Anywhere

Ruru Server listens on 2 TCP ports:

| Port | Purpose | Expose to the internet? |
|---|---|---|
| **8443** (configurable) | Agent enrollment, heartbeats, policy, reports, and signed updates | **Yes**, if you manage devices outside your office LAN. Uses mutual TLS 1.3 pinned to your Ruru installation CA. |
| **9443** | Admin Console (Web UI and REST API) | **No by default.** Keep on your office LAN, VPN, or Azure Bastion. Only expose over HTTPS behind a reverse proxy if you need remote admin access without VPN. |

## Choose your deployment guide

| Where Ruru Server runs | Guide |
|---|---|
| Office server behind a router (NAT) | [office-nat.md](office-nat.md) |
| Microsoft Azure VM | [azure-vm.md](azure-vm.md) |
| Linux VPS (DigitalOcean, Hetzner, Linode, Vultr, etc.) | [linux-vps.md](linux-vps.md) |
| Home lab or dynamic residential IP | [home-lab.md](home-lab.md) |
| Behind a reverse proxy (nginx, HAProxy, Caddy) | [reverse-proxy.md](reverse-proxy.md) |

## Quick checklist for any remote deployment

1. Create a DNS **A** (or **AAAA**) record pointing to your public IP, for example `ruru.example.com`.
2. Open or forward **TCP 8443** (or external **TCP 443** forwarded to internal **8443**) to Ruru Server.
3. In the Console, open **Settings -> Server addresses**, enter your public DNS name and public agent port, and click **Save server addresses** (owner passkey step-up).
   - Ruru Server immediately reissues its agent TLS certificate with the new name without restarting.
   - Connected agents receive the updated list on their next policy poll while keeping their original enrollment address as a final fallback.
4. Click **Test reachability** in **Settings -> Server addresses** to confirm the server answers with its own pinned Ruru CA certificate.

## Important notes

- **Use a DNS name, not a bare IP.** If your public IP ever changes, updating DNS keeps all remote agents connected. Bare public IPs require explicit confirmation in Settings.
- **Do not put an HTTP/HTTPS-terminating proxy in front of port 8443.** Cloudflare orange-cloud proxy, Azure Application Gateway (HTTP mode), and standard nginx `http {}` blocks terminate TLS and break agent mutual TLS pinning. Always use TCP passthrough (`stream` / `mode tcp`) or direct port forwarding.
- **CGNAT warning.** If your ISP uses Carrier-Grade NAT (your router WAN IP is in `100.64.0.0/10` or differs from your public IP), port forwarding will not work. Use a VPS, Azure VM, or a WireGuard/Tailscale tunnel (see [home-lab.md](home-lab.md)).
