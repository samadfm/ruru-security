<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# B-101 Tool parity matrix (research 22 Dec, Claude)

Method: study each free tool's features and settings, build the same and better in our own code. No copying of their code or data. Sources were web searches on 22 Dec 2026.

## Remote access: comparable open source tools
Their features: unattended access, file transfer, clipboard sync, multi monitor, remote printing, session recording, chat, codecs VP8 VP9 AV1 H264 H265, end to end encryption with NaCl, self hosted rendezvous and relay. Pro tier adds OIDC, LDAP, 2FA, address book, log management, device management, permission control, multiple relays with nearest pick. MeshCentral (Apache 2.0) adds recorded sessions, file sharing, mobile. Tactical RMM uses MeshCentral for remote.
Ruru target: all of the above except remote printing, with our own relay through the server, permission control by role, audit log, 2FA by passkey step up, recording off by default. Better: one agent, one login, RLS tenant isolation, consent banner, no inbound ports.

## RMM: Tactical RMM, NetLock RMM, MeshCentral
Tactical: Go agent, scripts, checks and alerts, patch management, automation policies, remote background tools, software install, MeshCentral remote. NetLock (AGPL 3): multi tenancy, security baseline management, free up to 25 devices.
Ruru target: scripts library with parameters, checks (disk, service, process, ping, event log) with alerts, automation policies per client and site, patch approval rings and windows, software install and uninstall, remote background tools (services, processes, event log, files), custom fields, reports. Better: security baselines from OS built in controls and drift detection in the same console.

## Password vault: Passbolt, KeePassXC and other open source password managers
The leading self hosted vault server (AGPL 3, Rust): organisations and collections, TOTP, Send, emergency access, admin panel, SSO. Passbolt: OpenPGP, granular sharing permissions, audit logs, browser extension first. 
Ruru target: item types, folders, search, generator, TOTP, attachments, import and export (vault JSON), collections per client and group, sharing, Send with expiry, emergency access, password health report, audit events, browser extension autofill, admin view without secrets. Better: passkey login, per client RLS, offline breach list check, tie to device inventory.

## Endpoint management and security: Fleet (osquery), Wazuh
Fleet (MIT, osquery based): MDM, patching, software deploy, scripts, policies, compliance, vulnerabilities, Linux management, GitOps. Wazuh: SIEM and XDR, software inventory, file integrity monitoring.
Ruru target: policy checks (yes or no queries per OS) with compliance score, vulnerability matching (exists), file integrity monitoring for chosen folders, event log collection and alerts, config as code export and import of templates.

## Gaps to build next (queued)
Password health report, vault emergency access and Send, remote permission policy and audit page, checks and alerts framework review, file integrity monitoring, compliance policy queries.