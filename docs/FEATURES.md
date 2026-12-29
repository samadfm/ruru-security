# Ruru Feature Catalogue

Owner: Claude. Requested by Sam on 2026-12-01. Target is small and medium businesses (ADR-021); every feature is configured by admins in the Ruru Server console and enforced by the agent. Phases follow `docs/ROADMAP.md`.

Every feature has a plain name (what users see) and a technical name (what developers use). The plain name is the only one shown in Simple mode (see `docs/UX.md`).

## 1. Protection features

| Plain name | Technical name | How Ruru builds it | Phase |
|---|---|---|---|
| Security score | Posture management | Declarative checks (`posture/`), score out of 100 | 1 |
| Virus protection | Anti malware | Microsoft Defender managed through WMI and MpCmdRun; Ruru keeps it on, updated and explained | 1 |
| Ransomware shield | Ransomware protection | Turns on Defender Controlled Folder Access with consent, plus Ruru canary files in protected folders that raise an alert the moment anything changes them | 1 |
| Ransomware restore | Ransomware recovery | Restores files from canary and backup locations; audit only in this release | Preview (off by default) |
| Firewall | Host firewall management | Friendly control panel over Windows Firewall: per app allow or block, network type (home or public), alert when a new program starts listening for incoming connections | 1 |
| Threat watch | EDR (endpoint detection) | ETW telemetry, RES events, RDL rules | 2 |
| Stop and clean | Response and remediation | Kill process, quarantine, block, remove startup entries, restore | 3 |
| USB control | Device control | Windows removable storage policies (block all, read only, or allow list by device ID), alert on every new USB device | 3 |
| Camera and microphone watch | Webcam and microphone protection | Reads Windows privacy usage records for camera and microphone; alerts when an unfamiliar app turns them on; one click to block that app | 3 |
| Web protection | Web filtering and anti phishing | `ruru-dns`, a local DNS filter on 127.0.0.1 that blocks malware and phishing domains from open, licence compatible threat lists; browser policies so Chrome, Edge and Firefox use it | 4 |
| Family safety | Parental control | Category blocking, safe search enforcement and time schedules in `ruru-dns`, per Windows user | 4 |
| Home network check | Network inspector | Lists devices on the home network, alerts on new devices, checks the router for risky open services with consent | 4 |
| App update check | Vulnerable software detection | Lists outdated apps through the Windows package manager and flags ones with known security fixes | 4 |
| Data guard | DLP and data discovery (the Matters.AI style feature) | `ruru-vault-worker` finds sensitive data with NZ aware recognisers; alerts on risky copies | 5 |
| AI safe paste | GenAI data protection | Browser extension that warns before sensitive data is pasted into AI chat sites | 5 |
| Ruru helper | AI assistant | Local model through Ollama explains alerts and guides fixes | 5 |
| Email protection | Anti spam and anti phishing | Mailbox connector (IMAP, Microsoft 365, Gmail) that scores messages for spoofing (SPF, DKIM, DMARC results), lookalike domains, dangerous links and attachments, and moves spam to a Ruru folder | 6 |
| Exploit protection | Exploit mitigation | Posture checks and guided setup for Windows exploit protection settings | 6 |
| Secure banking mode | Browser hardening | Opens banking sites in a separate clean browser profile with extensions off | 7 |
| Password vault | Vault server management | Deploys and manages vault server with hardened defaults, encrypted backups, audit integration | Preview (off by default) |
| Browser extension | Password vault and AI safe paste | Published first for Microsoft Edge; managed Windows devices receive it through Edge enterprise policy | Preview (off by default) |
| Application control | Application control | Audit mode only; blocks unapproved executables when enabled | Preview (off by default) |
| Software install | Software deployment | Installs only from manifests signed with the offline release key | Preview (off by default) |
| Mac agent enrollment | macOS agent | Enrollment via PKG or MDM | Beta (off by default) |

## 2. Management features (Ruru Server)

| Plain name | Technical name | Phase |
|---|---|---|
| Devices | Inventory: hardware, OS, software, users, last seen | 1 |
| Add devices | Enrollment tokens and installers (MSI, PKG, DEB, RPM) | 1 |
| Rules | Policies by company, group or device | 1 |
| Updates and patches | Patch management for OS and third party apps, with rings and schedules | 2 |
| Actions | Signed remote commands: scan, isolate, kill, quarantine, unblock USB | 1 to 3 |
| Team | Admin roles, MFA, SSO, 2 person approval | 1 |
| Activity | Audit log | 1 |

## 2a. Earlier management notes

| Plain name | Technical name | Phase |
|---|---|---|
| My devices | Multi device view | 8 (Hub) |
| Family or business account | Tenant | 8 (Hub) |
| Shared rules | Policy | Local in 1, pushed by Hub in 8 |
| Reports | Reporting | 3 local, 8 Hub |

## 3. Deliberately not included

* Our own antivirus signature engine. Ruru uses Microsoft Defender as its antivirus engine on Windows. We say this plainly and never claim our own detection engine.
* A kernel driver. It needs Microsoft signing and a large team to keep safe. We use user mode Windows features only.
* Cloud lookups by default. Every online feature is opt in.
* Interactive remote shell. Signed scripts remain as the way to run code on devices.
