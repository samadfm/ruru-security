# Ruru Roadmap

Target pace: 1 owner part time with 2 AI developers. Dates are goals, not promises.

| Phase | Version | Target | Goal | Exit criteria |
|---|---|---|---|---|
| 0 | none | Dec 2026 | Foundation | Repo, docs, CI, lab, Go and Svelte skeletons, core libraries (RES, IPC, posture) |
| 1 | 0.1 | Mar 2027 | Server and Windows agent | Ruru Server with console, login with MFA, roles, enrollment tokens, MSI installer, mutual TLS, device inventory, policies, Defender management, posture score, scan from console, audit log |
| 2 | 0.2 | May 2027 | Control | USB control, firewall rules, web filtering, Windows and third party patch management with rings, monitoring tab, script runner, asset inventory |
| 3 | 0.3 | Jul 2027 | Detect and respond | ETW telemetry, RDL engine, 30 tested rules, alerts, signed remote response actions, 2 person approval; first public GitHub release |
| 4 | 0.4 | Sep 2027 | Email security | Microsoft 365 and Google Workspace connectors, anti phishing, anti spam, malicious link and attachment checks |
| 5 | 0.5 | Nov 2027 | Linux agent | eBPF telemetry, ClamAV and YARA X scanning, patching |
| 6 | 0.6 | Jan 2028 | XDR and AI | Cross device and email correlation, AI assistant, data security |
| 7 | 0.7 | Mar 2028 | macOS agent | Signed and notarised agent, Endpoint Security entitlement |
| 8 | 1.0 | 2028 | Scale | High availability option, external security audit |

## Release rule

Ruru goes public on GitHub only after Phase 3 passes in the lab and Sam signs off.

## Post-1.0

* Interactive remote shell with per-command signing (planned for a later version).
