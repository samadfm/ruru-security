# B-052 Install anywhere: public names, NAT, cloud and remote agents

Status: draft 1, 2026-12-07, owner requirement (Sam): a self hosted Ruru server may run in an office behind NAT with port forwarding, on Azure or any cloud VM, or at home; agents may sit on the same LAN, in branch offices, at home or on laptops anywhere. Admins must be able to use their own name such as ruru.example.com, like vault server or Plane, from the first install.

## 1. What exists today
1. Agent listener on port 8443 (mTLS, pinned Ruru CA), console on 9443 (localhost by default, LAN mode optional).
2. RURU_TLS_HOSTS and RURU_CONSOLE_HOSTNAME are read only at start from the environment; the server certificate covers them.
3. Install bundles carry up to 8 server addresses in order; the agent fails over between them. The Advanced settings on Add devices let the admin type them per install.
4. Gap: no place in the console to set a public name, the certificate is not reissued when one is added, already enrolled agents never learn a new address, and there is no guide for port forwarding, cloud firewalls or reverse proxies.

## 2. Design
1. Settings, Server addresses page (owner only, passkey step up, audited). Fields: public name (DNS name preferred, public IP allowed), public agent port (default 8443, may differ from the internal port when the router forwards for example 443 or 8443), optional extra names (second ISP, VPN name). LAN addresses are detected and listed read only.
2. Certificate. Saving reissues the agent listener leaf certificate from the existing Ruru CA with every name and IP as SANs and reloads it without a restart (tls.Config GetCertificate). The CA does not change, so enrolled agents keep trusting the server. Names are validated (no wildcards, no internal TLDs mixed with public in error, max 16 names).
3. Address order in new install bundles: public name first for laptops and remote sites, LAN address second, so a laptop that comes back to the office still connects. The admin can reorder per install as today.
4. Enrolled agents learn changes. The policy answer carries the current address list, and the agent stores it after checking that each entry is a valid host and port. Safety: a server that lies about addresses gains nothing, because the agent only talks to a server that proves the pinned Ruru CA; the list is capped at 8 and the original enrolment addresses are kept as a last fallback so a bad edit cannot strand agents.
5. Reachability check. A Test button asks the server to report what it sees and gives plain advice: name does not resolve, name resolves to another IP, port closed from outside (optional check through the agent of an enrolled remote device, never a third party service by default).
6. Console exposure. Only the agent port needs to be reachable from the internet. The console stays on the LAN or VPN by default; the page says so plainly. Publishing the console to the internet is an explicit choice with a warning, passkeys only, and a reverse proxy option.
7. Reverse proxies and load balancers. The agent port must be TCP passthrough (no TLS termination), because agents use mTLS with the Ruru CA. Document nginx stream, HAProxy tcp mode, Caddy layer4 and Azure Load Balancer (layer 4). Application Gateway or Cloudflare proxy in HTTP mode will not work for the agent port; say so. The console may sit behind a normal HTTPS reverse proxy using RURU_TRUSTED_PROXIES.
8. Dynamic IPs and CGNAT. Recommend a DNS name (the ISP static IP or a dynamic DNS name). If the office is behind CGNAT with no public IP, the guide offers a VPN (WireGuard, Tailscale) or a small cloud VM. Cloud hosting relay is a paid Cloud feature later, not needed for self hosting.
9. Guides in docs/deploy: office with router port forward, Azure VM (NSG rule for 8443 only, console via Bastion or VPN), any Linux VPS, home lab, reverse proxy examples. Plain steps and a checklist.
10. Linux server support for self hosting on cloud VMs (today the server packaging is Windows): a systemd unit and install script for Ubuntu and Debian with PostgreSQL 16. Needed for Azure and VPS installs; Docker is optional later and never required.

## 3. Open questions for review
1. Should the public agent port default to 443 when the server has a public name, to pass strict outbound firewalls at customer sites?
2. Is pushing the address list through policy safe enough without a signature, given the pinned CA?
3. Let's Encrypt for the console on a public name: built in ACME (golang.org/x/crypto/acme/autocert) or leave it to a reverse proxy?

## Revision 2 after Gemini hostile review (2026-12-07, all accepted)
R2.1 Hairpin NAT. Many office routers cannot loop a public name back inside the LAN. The agent dials its address list concurrently with a 300 ms stagger (happy eyeballs style), keeps the first that completes the mTLS handshake with the pinned CA, and retries the others only when it fails. No 30 second sequential timeouts.
R2.2 Reachability test is not a scanner. It only tests the saved, validated addresses, 3 s timeout, and passes only when the far end completes a TLS handshake that presents the Ruru CA. No free form host input.
R2.3 Identity by CA, not by IP. The agent verifies the chain against the pinned Ruru CA and checks a fixed installation identity in the leaf (a URI SAN urn:ruru:installation:<id>), with SNI set to the configured name. A changed public IP or a LAN IP fallback no longer breaks the connection.
R2.4 Dynamic IPs. A bare public IP needs a confirmation (use a DNS or dynamic DNS name instead); the leaf is reissued automatically when the detected interface addresses change.
R2.5 Proxy headers. The server refuses to start when RURU_TRUSTED_PROXIES contains a public wide range such as 0.0.0.0/0; WebAuthn RP ID and origin checks use the configured console name, never forwarded headers.
R2.6 Reverse proxy docs lead with nginx stream and HAProxy tcp mode (both packaged on Ubuntu and Debian); Caddy layer 4 is noted as needing a custom xcaddy build.
Answers: agent port stays 8443 by default, 443 documented as an option through port forwarding or a layer 4 proxy; the address list in the mTLS policy answer needs no extra signature (pinned CA), with validation, a cap of 8 and the enrolment addresses kept as a last fallback; Let's Encrypt for a public console is left to a reverse proxy (a 6 line Caddyfile in the docs), no ACME code in Ruru.
