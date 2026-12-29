# Office Server Behind a Router (NAT)

Use this guide when Ruru Server runs on a Windows or Linux machine inside your office network and you want laptops or client devices outside the office to report in.

## 1. Give Ruru Server a fixed LAN IP

Create a DHCP reservation on your office router (or set a static IP on the server), for example `192.168.10.20`.

## 2. Create a DNS record

In your domain registrar or DNS host, create an **A** record:

- Name: `ruru` (so the full name is `ruru.example.com`)
- Value: your office public IPv4 address
- TTL: 300 seconds

If your office ISP gives you a dynamic IP, set up Dynamic DNS (DDNS) on your router and point a CNAME (or use the DDNS hostname directly).

## 3. Forward only the agent port on your router

Add 1 TCP port forwarding rule on your router:

- **External port:** `8443` (or `443` if you prefer standard HTTPS port for restrictive client firewalls)
- **Protocol:** TCP only
- **Internal IP:** `192.168.10.20`
- **Internal port:** `8443`

Do **not** forward port `9443` (the Console) to the internet. Keep the Console on your office LAN or reach it over your office VPN.

Make sure the Windows Firewall or Linux firewall on Ruru Server allows inbound TCP `8443`.

## 4. Configure Server addresses in Ruru Console

1. Open the Console on your office LAN (`https://192.168.10.20:9443`).
2. Go to **Settings -> Server addresses**.
3. Set **Public DNS name** to `ruru.example.com`.
4. Set **Public agent port** to `8443` (or `443` if you forwarded external 443 to internal 8443).
5. Click **Save server addresses** and approve with your owner passkey.
6. Click **Test reachability**.

## Hairpin NAT note

Some office routers do not support hairpin NAT (NAT loopback), meaning devices inside the office cannot reach the public IP from inside the LAN. Ruru handles this automatically:

- Agents receive both your public address (`https://ruru.example.com:8443`) and your detected LAN address (`https://192.168.10.20:8443`).
- Agents dial addresses in staggered parallel (300 ms apart) and pick whichever answers first.
- If **Test reachability** from the server itself fails on the public name due to missing hairpin NAT, test from a mobile hotspot or external laptop to confirm the port forward works.
