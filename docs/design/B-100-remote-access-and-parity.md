<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# B-100 Remote access, reverse engineered feature parity, and built in OS security control

Status: APPROVED 22 Dec by Claude on Sam's decision. Written by Claude.

## Rule from Sam
When Sam names a tool, we study what it does, every feature and every parameter, and build the same and better in our own code. We never copy their data or their code. Remote access, vault, patching and scripts are all one agent and one server: the Ruru agent already has mTLS, signed commands and passkey step up, so no second agent is needed.

## 1. Remote access (RustDesk idea, our own build)
How the free tools work: the agent registers a stable Remote ID with a rendezvous server, shows a one time or permanent password, a relay server forwards the encrypted stream when a direct path fails, the viewer asks for ID and password, and the host user can accept or refuse.

Ruru design:
- Remote ID: 9 digits derived from the device id (HMAC with a server secret, collision checked), unique per installation. Shown in the tray and in the console device page.
- Access modes: (a) Attended: a one time password shown in the tray, valid 10 minutes, single session, host user must press Accept (always for Home customers). (b) Unattended: policy per client lets MSP admins connect without a prompt, only after passkey step up, with a visible banner on the host and an audit log row. Home computers can only be unattended if the family owner turns it on.
- Admin's own agent (Sam's idea): the admin can open Remote Control from the admin's console or from the admin's own agent tray: it lists the computers the admin may access (RBAC and RLS decide), or the admin types Remote ID and password for a computer outside the list.
- Transport: no inbound ports. The agent keeps its outbound mTLS connection. The viewer (console in the browser) connects to the server over WebSocket with a session token. The server relays binary frames between the two ends, never stores them. End to end encryption between viewer and agent using a key exchange signed by the device identity so the server cannot read the screen. First version relays through the server only (no direct peer path).
- Screen capture and input: a helper process in the user session (the tray process) because the service runs in session 0. Windows: Desktop Duplication API, SendInput. macOS and Linux later. Features by phase: view and control, clipboard text, file transfer (bounded), multi monitor, black screen privacy mode, Ctrl+Alt+Del, session recording off by default, chat, wake on LAN from another agent in the same network.
- Safety: every session has an audit row (who, device, start, end, mode), idle timeout, max length, rate limits, admin can kill a session, Home customers see a clear indicator and can end it at any time.

## 2. Password vault (vault server idea, our own build)
Parity target: item types (login, secure note, card, identity), folders, search, favourites, password generator, TOTP, attachments, import and export (vault JSON), organisations and collections (we use client and group), sharing, emergency access, send (expiring secure share), two step login, API keys, password health report (weak, reused, breached by offline list), events log, browser extension autofill, admin overview without seeing secrets. All items are encrypted in the browser, the server only stores ciphertext.

## 3. Patching and software (Tactical RMM idea)
Parity target: list missing updates per device, approve or decline per update, rings and maintenance windows, install now, reboot control, results and history, software inventory, install and uninstall software (winget, apt, brew), scripts library with parameters, scheduled tasks, run on groups, checks with alerts (disk, service, process, ping), automation policies per client and site, custom fields, remote background tools (services, processes, event log, file browser) before full remote control, reports.

## 4. Built in OS security control (EPP without our own engine)
Windows: Microsoft Defender settings through Set-MpPreference and the MDM style policy keys (real time protection, cloud protection, PUA, ASR rules, controlled folder access, network protection, exclusions), Windows Firewall profiles and rules, BitLocker status. macOS: application firewall (socketfilterfw), XProtect and Gatekeeper status, FileVault status, profiles. Linux: ufw or nftables, auditd, SELinux or AppArmor state, optional ClamAV. We read state, set policy, and report drift. We say clearly in the console which engine is the OS own one.

## 5. Build order
1. Remote session records, Remote ID, one time password, audit (server and agent).
2. Relay transport with tests using fake peers.
3. Windows capture and input helper in the tray process.
4. Console viewer page (canvas, mouse, keyboard) with step up.
5. Clipboard, file transfer, multi monitor, privacy mode.
6. macOS and Linux hosts.