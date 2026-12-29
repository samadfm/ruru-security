<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# B-062 Ruru Security desktop app (Home) and Home in the console

Status: draft 1, 2026-12-09, from Sam's walk through of a leading home internet security suite. Rule: every screen and switch maps to something real; Windows features are powered by Microsoft Defender and Windows, and the app says so in About and Help.

## 1. Desktop app (Windows, opened from the tray), 1 product: Ruru Security (device plus internet protection)
Shell: a small native window (WebView2) showing a Svelte UI bundled in the agent; it talks to the agent only through the existing local IPC with its permission tiers. No local web server.
1. Overview: big status (You are protected, or the 1 thing to fix with a Fix button), last scan, last update, licence, cards for Web protection, Network protection, Ransomware protection, Password vault.
2. Scan: Quick, Full, Custom (choose folders), Removable media (USB), Boot time offline scan (Defender offline scan, needs a restart, warns first); scan history.
3. Update: app version, protection signatures version and date, each module with version and build date (agent, tray, updater, web guard, policy engine, Defender platform and engine), Check now.
4. Tools: Quarantine (restore with confirmation, delete), Protection history (log), Running processes (with signer and reputation), Network connections (per process), Security report (week and month in plain words), Scheduler (scans and updates), Submit a sample to Microsoft (opens the official submission page), Disk cleanup (Windows Storage Sense, temp files).
5. Setup with toggles and a detail page each:
   Device protection: Real time protection, Device control (USB), Behaviour blocking (ASR rules, our HIPS equivalent), Ransomware protection (Controlled folder access), Camera and microphone report (which apps used them; Windows privacy settings to block), Game mode (silent notifications, scans postponed while a full screen app runs).
   Internet protection: Web protection (Network Protection plus SmartScreen), Safe banking (opens the bank site in Edge with strict SmartScreen and InPrivate, extensions off), Parental control (web categories per Windows user, from the Ruru web guard), Phishing protection.
   Network protection: Firewall (on, Block all traffic, Pause for 10 minutes, plain list of blocked apps with Unblock), Network attack protection (Defender Network Protection and malicious IP blocking), Botnet protection (same, shown honestly as part of Network Protection), Home network check (devices on the Wi Fi, router admin password warning, open ports on this PC).
   Security tools: Password vault, Anti theft (Windows Find my device status and link, Windows account password, auto login warning), Browser privacy check.
   Import and export settings (signed file).
6. Advanced setup: detection level (Cautious, Balanced, Aggressive mapped to Defender cloud block levels), PUA, exclusions with expiry, scan options, update channel, notifications, privacy (what Ruru sends), connectivity (proxy), troubleshooting (collect logs, reset to defaults).
7. Help and support: knowledge base, contact, licence and account, About (versions, Defender disclosure, open source licence).
Business devices: the same app shows the MSP policy read only with Managed by your IT provider, and only the actions the policy allows.

## 2. Console: Home
1. A Home section above Clients (shown when the Home edition is on): Home customers who signed up on the website, their devices, licence status (1 licence: Ruru Security, device plus internet protection), last seen, alerts, support notes.
2. Home customers get a simple web account page: devices, vault, kids web rules, subscription.

## 3. Honest mapping
Every feature above is built from: Microsoft Defender (scans, real time, signatures, Network Protection, ASR, Controlled folder access, offline scan), Windows (firewall, Find my device, Storage Sense, camera privacy), and Ruru's own code (web guard, vault, reports, home network check, UI). Things we do not have (own IDS engine, webcam blocking driver) are never shown as ours.