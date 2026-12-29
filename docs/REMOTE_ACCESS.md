# Ruru Remote Access v0.1 (ADR-028)

Source: Sam, 2026-12-01 19:15 NZT. Goal: the admin opens a remote desktop to any device straight from the console, like an RMM, with the user asked for permission by default.

**Note:** The interactive remote shell is not part of this release. Signed scripts remain as the way to run code on devices. The remote desktop feature described here is a separate module, off by default, and will be enabled by the Owner in Settings when released.

## 1. Why this needs extra care

Remote access tools are among the most attacked software in the world. In 2024 alone: ScreenConnect had a login bypass (CVE-2024-1709) used to spread ransomware through MSPs; AnyDesk was breached and had to revoke its code signing certificate; TeamViewer's corporate network was entered by a state group. In 2021 the Kaseya RMM was used to push ransomware to about 1,500 businesses at once. A remote desktop inside Ruru turns every Ruru Server into a key to every desk it manages, so it is designed as if attackers will target it first.

## 2. Decisions

1. Separate module, off by default. The remote desktop code is not in the core agent. It is a signed helper (ruru-remote.exe) that the agent starts only for a session and that exits when the session ends. Idle cost: zero. If a Client does not enable the module, the helper is not even installed.
2. Consent by default. The person at the device sees a dialog with the admin's name, the Client name and the reason, and must click Allow. No answer in 60 seconds means no session.
3. Unattended access (no prompt) is off by default and can be enabled only:
   * per Client, by the installation Owner, with a WebAuthn security key approval;
   * for devices with nobody at them (servers, kiosks), or a time window the Client agreed to;
   * with a visible notice on the device during the session (border and banner) all the same.
4. No vendor access. In an open source, self hosted product, the person who wrote Ruru has no access to anyone else's installation. Super admin means the Owner of that installation only. There is no master key, no hidden account and no support backdoor. This is a promise in SECURITY.md and is tested.
5. Every session is a signed command (PROTOCOL.md section 7), Tier 2: the admin needs WebAuthn at session start, the session is bound to 1 device and 1 admin, and it expires after the set limit (default 60 minutes, extendable with a fresh approval).
6. The person at the device can always end the session with 1 click, and can see the whole time who is connected.
7. Separate permissions, each off unless the policy turns it on: view only versus control, clipboard, file transfer, reboot and reconnect, switch to the sign in screen.
8. Full audit: who, which device, when, how long, consent given by whom, which permissions were used. Optional screen recording per Client, stored encrypted with the same retention rules as evidence.

## 3. How the connection works

1. No inbound ports on the device. The helper connects out to the Ruru Server, using the agent's device certificate.
2. Video and input travel with WebRTC (DTLS SRTP encryption) through a relay inside the Ruru Server. The browser console is the viewer, so admins install nothing.
3. The Server relay only forwards packets for a session that has a valid signed session token; tokens are single use and bound to both ends.
4. Screen capture uses the Windows Desktop Duplication API and hardware video encoding where present, so CPU use stays low. Frame rate drops automatically when nothing changes on screen.
5. The helper runs in the user's session for consent and capture. The sign in screen and UAC prompts run on the secure desktop; viewing them needs the extra permission in point 2.7, and is never available in consent mode, so a remote admin can never approve a UAC prompt on the user's behalf without that permission.

## 4. Studying existing tools (clean room, CLEAN_ROOM.md)

Read for design ideas only, no code copied: RustDesk (AGPL), MeshCentral (Apache 2.0), Apache Guacamole (Apache 2.0). A WebRTC library (Go, pion/webrtc, MIT) can be used as a dependency after the supply chain checks in SUPPLY_CHAIN.md.

## 5. Phasing

Phase A: attended remote desktop on Windows with consent, view and control only, audit. Phase B: clipboard, file transfer, recording, unattended for servers. Phase C: Linux (X11 and Wayland portals) and macOS (Screen Recording and Accessibility permissions are user granted on macOS by design).

## 6. Tests required before release

1. A session without a valid signed command is refused by the helper.
2. Consent timeout and Deny both end with no frames sent.
3. Unattended mode can not be turned on without Owner WebAuthn.
4. A stolen session token can not be reused or used for another device.
5. The relay drops traffic for unknown sessions.
6. Fuzzing of the input event decoder in the helper.
7. Idle cost with the module enabled but no session: helper not running.
