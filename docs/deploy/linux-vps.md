# Deploying Ruru Server on a Linux VPS

This guide covers any standard Linux VPS (Ubuntu 24.04 LTS / Debian 12 on Hetzner, DigitalOcean, Linode, Vultr, or local NZ VPS providers).

## 1. DNS record

Point an **A** record (for example `ruru.example.com`) to your VPS static public IPv4 address (and optionally an **AAAA** record for IPv6).

## 2. Firewall (UFW or nftables)

Allow SSH (restricted to your admin IP or VPN) and TCP `8443` for agents. Keep port `9443` (Console) and `5432` (PostgreSQL) closed to the public internet.

Example with UFW:

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp
sudo ufw allow 8443/tcp
sudo ufw enable
```

To reach the Console without exposing port `9443`:

- Use WireGuard or Tailscale on the VPS and access `https://<vpn-ip>:9443`, or
- Tunnel via SSH: `ssh -L 9443:127.0.0.1:9443 user@ruru.example.com` and open `https://localhost:9443`.

If you want the Console publicly reachable over standard HTTPS with automatic Let's Encrypt certificates, see [reverse-proxy.md](reverse-proxy.md).

## 3. Run Ruru Server

> Note: Automated Debian/Ubuntu `.deb` packaging is tracked separately; until then, run the `ruru-server` binary as a dedicated non-root `systemd` service with PostgreSQL bound to `127.0.0.1:5432`.

## 4. Set Server addresses in the Console

1. Open the Console and go to **Settings -> Server addresses**.
2. Enter your DNS name (`ruru.example.com`) and public agent port (`8443`).
3. Click **Save server addresses** (owner passkey step-up).
4. Click **Test reachability** to confirm external reachability and certificate verification.
