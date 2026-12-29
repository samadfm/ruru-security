# Deploying Ruru Server in a Home Lab

Use this guide when running Ruru Server on a home PC, mini-PC, or home server.

## 1. Check whether your ISP uses CGNAT

Log into your router and compare its **WAN IP** with the IP shown by a public IP lookup:

- **They match:** You have a routable public IPv4 address. Follow the Dynamic DNS + port forward steps below.
- **They differ (or WAN IP starts with `100.64.` through `100.127.`):** Your ISP uses Carrier-Grade NAT (CGNAT). Router port forwarding will not work. Ask your ISP for a static IPv4 address, or use the VPN/VPS option in section 4 below.

## 2. Set up Dynamic DNS (DDNS)

Because residential public IPs change periodically:

1. Create a Dynamic DNS hostname (for example `myruru.duckdns.org` or a DDNS hostname updated by your router or Cloudflare API script).
2. Avoid entering a bare public IP in Ruru. If your IP changes, agents using a DNS name reconnect automatically as soon as DDNS updates.

## 3. Port forward TCP 8443

1. Reserve a fixed LAN IP for your Ruru Server host on your router.
2. Forward **TCP 8443 -> `<server-lan-ip>:8443`**.
3. Do **not** forward port `9443` (Console).
4. In Ruru Console **Settings -> Server addresses**, set **Public DNS name** to your DDNS hostname and **Public agent port** to `8443`, then click **Save server addresses** and **Test reachability**.

## 4. CGNAT workaround (WireGuard or Tailscale)

If your ISP uses CGNAT and you cannot get a static IP:

- **For your own devices only:** Install Tailscale or WireGuard on Ruru Server and on each endpoint, then add the server's Tailscale/WireGuard hostname or IP in **Settings -> Server addresses**.
- **For client devices without VPN:** Rent a small NZ/AU Linux VPS (see [linux-vps.md](linux-vps.md)) and either run Ruru Server directly on the VPS, or forward TCP `8443` over a WireGuard tunnel from the VPS to your home server using nginx `stream` or HAProxy `mode tcp` (see [reverse-proxy.md](reverse-proxy.md)).
