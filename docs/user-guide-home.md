# Home User Guide

This guide is for people using Ruru on their personal devices through **Ruru Security Home** (the planned cloud edition for individuals and families).

> **Note:** Ruru Security Home is not yet released. This guide describes the planned experience. The open source Community edition is for businesses and MSPs who self host the server.

## What is Ruru Security Home

Ruru Security Home is a cloud service that protects your personal Windows, macOS, and Linux computers. You install a small agent on each device. The agent manages your built in security (Microsoft Defender on Windows, XProtect on macOS), checks your security settings, blocks dangerous websites, controls USB devices, and keeps your software up to date.

You manage everything from a simple app on your computer — no server to run, no console to log in to.

## The app

After installing, you get a **menu bar / system tray app** with a simple dashboard:

### Main view

- **Security score** (out of 100) — big number at the top
- **Protection modules** — cards for each feature:
  - **Antivirus** — Microsoft Defender / XProtect status
  - **Web protection** — Blocks malware and phishing sites
  - **USB control** — Blocks unknown USB drives
  - **Firewall** — Simple presets (Home, Cafe, Travel)
  - **Updates** — Shows outdated apps and OS updates
  - **Vault** — Password manager (Preview, off by default; enabled by Owner in Settings)
- **Run scan** button — one click quick scan
- **Settings** — gear icon for preferences

### Colors

- **Green** — All good
- **Yellow** — Something needs attention (tap to see what)
- **Red** — Threat found or protection off

## Protection modules

### Antivirus (always on)

- **Windows**: Manages Microsoft Defender (real time protection, cloud protection, automatic signature updates, scheduled scans).
- **macOS**: Monitors XProtect and Gatekeeper status.
- **Linux**: Uses ClamAV with automatic updates (planned).

You don't configure this. It stays on. If Defender/XProtect turns off somehow, Ruru turns it back on and alerts you.

### Web protection (on by default)

A local DNS filter runs on your computer (`127.0.0.53`). It blocks:
- Known malware domains
- Known phishing domains
- Newly registered domains (optional)

**Fail open**: If the filter ever breaks, it automatically disables itself within 2.5 seconds so your internet keeps working.

You can:
- Temporarily pause (for 15 minutes, 1 hour, or until restart)
- Add a site to your personal allow list
- See blocked sites in the activity log

### USB control (off by default)

When turned on:
- **Block all**: No USB storage devices work
- **Read only**: USB drives mount read only
- **Allow approved**: Only devices you explicitly approve work

When you plug in a new USB drive, a notification asks: "Allow this USB drive?" You choose **Allow once**, **Always allow**, or **Block**.

### Firewall (simple presets)

- **Home** — Allow incoming from local network, block from internet
- **Cafe** — Block all incoming, allow outgoing
- **Travel** — Strict: block incoming, only allow apps you've approved

Advanced: You can allow or block specific apps from accepting incoming connections.

### Updates (always checking)

Shows:
- OS updates (Windows Update, macOS softwareupdate, apt/dnf)
- App updates (Microsoft Store, winget, Homebrew, Flatpak — where available)

Click **Update all** to install everything. Or set a **maintenance window** (for example "2 AM to 4 AM") for automatic installs.

### Vault (Preview, off by default)

The password vault is a Preview feature. The Owner enables it in Settings.

A password manager powered by **vault server** (compatible with common vault apps).

- Browser extensions for Edge (published first), Chrome, Firefox, Safari
- Mobile apps for iOS and Android
- Desktop app
- End to end encrypted — only you can unlock your vault
- 2FA required
- Breach monitoring (checks Have I Been Pwned)
- Weak/reused password reports

## Notifications

You only get notifications for things that need your attention:

| Notification | What to do |
|--------------|------------|
| "Security score dropped to 72" | Tap to see which check failed. Usually a setting to turn on. |
| "Threat blocked: example.com" | Nothing. The site was blocked before it loaded. |
| "USB drive blocked: Kingston DataTraveler" | Tap **Allow** if it's yours. |
| "Updates ready to install" | Tap **Update now** or wait for maintenance window. |
| "Scan found 1 threat" | Tap to see details. Threat was moved to safety. |

No marketing notifications. No upsell inside alerts.

## Running a scan

1. Open the app (click tray / menu bar icon).
2. Click **Run scan**.
3. Choose **Quick** (common locations, ~1 minute) or **Full** (whole disk, ~15–30 minutes).
4. Scan runs in background. Notification when done.

## Settings

Click the gear icon:

| Setting | Options |
|---------|---------|
| **Security score target** | 70, 80, 90 (default 80) — alerts if below |
| **Scan schedule** | Quick daily, Full weekly (customizable) |
| **Maintenance window** | When to auto install updates (default 2–4 AM) |
| **Web protection** | On / Off (default On) |
| **USB control** | Off / Block all / Read only / Allow approved |
| **Firewall preset** | Home / Cafe / Travel / Custom |
| **Notifications** | Which notifications you see |
| **Vault** | Enable / Disable (Preview, off by default) |
| **Browser extension** | Enable / Disable (Preview, off by default; Edge first) |
| **Theme** | Light / Dark / System |
| **Language** | English (more later) |

## What Ruru does not see

- Your files, documents, photos
- Browser history (Web protection checks domains locally, no history sent)
- Keystrokes or passwords
- Screen content
- Which apps you use (only whether they're up to date)

The agent runs locally. Status goes to the cloud service so you can see it in the app. No personal data is uploaded.

## Installing on a new device

1. Open the app on an already protected device.
2. Go to **Settings → Add device**.
3. Choose **Windows**, **macOS**, or **Linux**.
4. A one time install command appears (copy it).
5. Run that command on the new device (Admin/root required).
6. The device appears in your app within seconds.

## Family sharing

- Up to 5 people (planned)
- Each person gets their own login
- Shared Vault collections (optional)
- Parental controls: category blocking, safe search, time schedules (via Web protection)
- Parent sees children's security scores; children see only their own

## Getting help

- **In app**: Settings → Help → common questions, step by step guides
- **Email**: support@ruru.security (planned)
- **Community**: GitHub Discussions (for self hosted edition)

## Privacy

- No telemetry by default. Crash reports and usage stats are opt in.
- No third party trackers.
- Your data stays in your chosen region (New Zealand, Australia, EU, US — planned).
- GDPR, NZ Privacy Act 2020, Australian Privacy Act compliant.

## Subscription

- **Base**: $5/month per device (antivirus management, web protection, USB, firewall, updates, security score)
- **Vault add on**: $2/month per device (password manager, breach monitoring, 2FA)
- **Family**: $12/month for up to 5 people, 10 devices (includes Vault)
- No annual contract. Cancel anytime.
- 14 day free trial.

## Why Microsoft Defender / XProtect

Ruru uses Microsoft Defender as its antivirus engine on Windows and XProtect on macOS. We say this plainly and never claim our own detection engine. These are built in, well tested, free, and updated by Microsoft and Apple. Ruru **manages, monitors, and explains** them — keeping them on, updated, and configured correctly — and adds web filtering, USB control, patching, and a password vault on top.

The About screen says: "Malware scanning by Microsoft Defender" or "Malware scanning by Apple XProtect".