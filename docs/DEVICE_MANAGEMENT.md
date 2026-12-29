# Ruru Device Management, Response, Sync and Dashboards v0.1 (ADR-027)

Source: Sam, 2026-12-01 19:11 NZT. This document records what the admin must be able to see and do from the console. Detailed design of each part follows in later versions; nothing here is built yet unless marked.

## 1. The promise to the admin

From the console, for every device in every Client, the admin can:

1. See what is happening: last sync, last scan, what was found, what was removed, security score, health, installed software, OS, disks, network.
2. Change any managed setting (on or off). The change reaches the device on the next sync, usually within seconds when online.
3. Respond to a threat: isolate, remove, kill, block, collect, with an undo where one exists.
4. Patch Windows, Linux and third party software on a schedule.
5. Read all of it as logs and as clear visual dashboards.

The user at the device can change nothing in Ruru (ADR-015 and IPC tiers).

## 2. Response actions

Every action is a signed command (PROTOCOL.md section 7). Destructive actions need approval per tenant policy. Every action and its result go to the audit log and the device timeline.

| Action | How on Windows | Undo | Approval default |
|---|---|---|---|
| Isolate device from network | Windows Filtering Platform rules: block all traffic except the Ruru Server, DNS to it, and DHCP. Rules owned by the agent, removed on release | Release isolation | 1 admin. Never automatic on critical_asset devices |
| Remove a threat found by Defender | Defender remediation (MpCmdRun and the Defender WMI threat actions) | Restore from Defender quarantine | Automatic for Defender detections, per policy |
| Quarantine a file Ruru found | Move to the agent quarantine folder (SYSTEM only ACL), keep hash and original path, using a handle opened once to avoid swaps | Restore | 1 admin |
| Kill a process | Terminate by process GUID (RES), never by name only, so a reused PID is never hit | None | 1 admin, or a playbook the admin enabled |
| Block a file hash or app | Defender custom indicator where available, otherwise AppLocker or WDAC policy | Remove block | 1 admin |
| Uninstall software | Product uninstall string run silently, or winget uninstall | Reinstall | 1 admin |
| Collect evidence | Process list, autoruns, recent events, chosen files, size capped, encrypted upload | Not needed | Analyst |
| Disable a local account or sign out users | Local account APIs | Enable | 1 admin |
| Run a signed script | Highest risk action; script must be in the signed library | None | 2 admins |

Interfering software: if something stops Defender, disables the firewall, installs a second antivirus that pushes Defender to passive mode, or keeps undoing a policy, Ruru raises an alert that names the program, shows what it changed, and offers actions (uninstall, block, set back). Ruru never removes software silently on its own except a confirmed threat under a policy the admin enabled.

## 3. Settings the admin controls (desired state)

The admin sets the desired value in a policy. The agent applies it, checks it every cycle, puts it back if something changed it, and reports drift as an alert. Turning a setting off in the console turns it off on the device at the next sync. Each setting shows: desired, actual, last checked, who changed it.

| Area | Settings |
|---|---|
| Defender | Real time protection, cloud protection, sample submission, PUA blocking, behaviour monitoring, network protection, controlled folder access, ASR rules one by one, scan schedule, signature update interval |
| Tamper Protection | Read and report only. Microsoft allows it to be changed only in the Windows Security app on the device, in Intune, or in the Microsoft Defender portal. It can not be set by PowerShell or registry. Ruru shows it as a top posture item with a guided fix for the person at the device |
| Firewall | Profiles on or off, block or allow rules, inbound default |
| BitLocker | Turn on with TPM, choose XTS AES 256, back up the recovery key to Ruru before encryption starts, rotate the key, show the key to authorised admins only with an audit record. Keys stored encrypted with a key held outside the database |
| Windows hardening | UAC level, SMBv1 off, RDP on or off, Network Level Authentication, screen lock timeout, guest account, autorun off, PowerShell logging |
| Devices | USB storage block, read only, or allow list by device id |
| Web | DNS filtering categories and block list (later phase) |
| Updates | Windows Update schedule, deferral, maintenance window, reboot rules |
| Accounts | Local admin list, local password rotation (LAPS style, stored like BitLocker keys) |

Note on Tamper Protection: while it is on, Defender protected settings can not be changed by any tool, including Ruru. That is good for security. Ruru therefore sets the Defender settings first during onboarding, then asks for Tamper Protection to be turned on. Defender exclusions also can not be added while it is on; Ruru does not need exclusions for itself.

## 4. What the agent reports (inventory and health)

| Group | Data | How often |
|---|---|---|
| System | Hostname, OS name, version and build, edition, install date, uptime, domain or workgroup, last user sign in | Daily, and on change |
| Hardware | Manufacturer, model, serial, CPU, RAM, TPM version, Secure Boot | Daily |
| Disks | Each drive: size, free space, file system, BitLocker status | Hourly |
| Network | Adapters, IP addresses, gateway, DNS servers, Wi Fi network name, public IP seen by the Server, listening ports | Hourly, and on change |
| Software | Installed programs with version and publisher, services, startup items, browser extensions (later) | Daily as a delta |
| Patches | Installed updates, missing updates with severity | Every 6 hours |
| Security | Defender status, last scan, signatures age, detections, firewall, posture score with each failed check | Every 15 minutes |
| Performance | CPU, memory and disk use averages, and the agent's own use | Every 5 minutes, sent as 1 small summary |

Only changes are sent after the first full report, which keeps traffic small.

## 5. Patching and scripts

1. Windows: Windows Update Agent API for scan, download, install, with maintenance windows and reboot rules per policy.
2. Third party apps: winget where present, with a curated app list.
3. Linux: apt, dnf, zypper through the agent, same windows and rules.
4. Signed scripts: scripts live in a library in the Server, each version signed by the signing helper after approval; running a script needs 2 admins with WebAuthn; output is size capped and stored; scripts run with a timeout and inside a Job Object. There is no interactive remote shell and no ad hoc script execution in this release.

## 6. Sync model

1. The agent keeps 1 connection open to the Server (PROTOCOL.md section 4). Commands, policy changes and alerts travel in seconds while the device is online.
2. Heartbeat every 60 seconds over that connection. The console marks a device offline after 3 missed heartbeats.
3. Events and inventory deltas are batched and compressed, and queued on disk when offline (bounded, oldest low value events dropped first).
4. Policies carry a version. On reconnect the agent sends the version it holds; the Server sends the newer one if any.
5. The console shows, per device: online or offline, last heartbeat, last full sync, policy version applied, last scan and result.
6. The console page itself updates live through server sent events, so nobody needs to refresh.

## 7. Logs and dashboards

Every item in sections 2 to 6 is a record the admin can search and export, and also feeds visuals.

| Page | Visuals |
|---|---|
| MSP overview (all Clients) | Clients by security score, open alerts by severity, devices offline, devices missing critical patches, top threats this week |
| Client overview | Score gauge and trend, protection coverage by module, alerts over time, devices needing attention, email threats blocked, risky sign ins |
| Device page | Header with health, score, online state. Tabs: Overview, Security (each check with fix button), Threats (found, removed, quarantined), Software, Patches, Hardware and disks, Network, Performance charts, Activity timeline, Settings (desired versus actual) |
| Email | Messages scanned, phishing blocked, top targeted users, actions taken |
| Identity | Risky sign ins, MFA coverage, new admin roles |
| Reports | Monthly PDF per Client for MSPs to send to their customers |

Rules: every chart has a table view and an export; colours meet contrast rules (UX.md); Simple mode shows the score, top 3 actions and nothing else.

## 8. How the agent behaves (its own conduct)

1. Lightweight always: ADR-026 budget is a release gate, not a goal.
2. It never kills a process, deletes a file, blocks the network or uninstalls anything except: a confirmed threat under a policy the admin enabled, or a signed admin command.
3. It never reads document contents except to scan them, and never sends files out except evidence the admin asked for.
4. Self protection: service runs as SYSTEM, its files and registry keys are ACL locked, the service can not be stopped by users, a watchdog restarts it, the updater only accepts signed packages, and any attempt to stop, change or uninstall it raises a high alert at the Server. An offline agent is itself an alert after the threshold.
5. Honest limit: a local administrator with full control can always fight software on the same machine. That is why Ruru alerts the Server immediately on tamper and why daily accounts should not be admins (posture check).

## 9. Packages and pricing (later)

Modules already carry an id and the 3 layer entitlement (ADR-025). Packages (for example Essentials, Advanced, Complete) will be named sets of modules per Client. Pricing and selling are deferred until the product works end to end; nothing in the build should hard code a price.

## 10. Build order

1. T-047: inventory and health collectors (section 4) as agent modules, plus their RES records.
2. T-048: desired state engine for settings (section 3), starting with Defender, firewall, UAC, SMBv1, USB.
3. T-049: response actions (section 2) starting with isolate, release, kill, quarantine, restore.
4. T-050: BitLocker enable with recovery key escrow, and local admin password rotation.
5. T-051: patching (Windows Update Agent, winget), then Linux.
6. T-052: console device page and dashboards (section 7), live updates.
7. T-053: signed script library and 2 admin approval.
