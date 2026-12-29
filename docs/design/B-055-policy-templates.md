<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# B-055 Policy templates (Trend Vision One style, honest about what Ruru can enforce)

Status: APPROVED by Claude (product owner) on 2026-12-21, on Sam's decisions in claude/ruru-simple-product-spec.md. Rider: Built in templates (Ruru Recommended as the Default, plus Strict and Monitor only) are locked and read only everywhere: no Edit button, and the server refuses writes to them. Admins create custom templates from scratch or as a copy, and edit, assign and delete only custom ones. A client or device with no assignment uses the Default.

Owner input: Trend Vision One lets an MSP build endpoint policy templates and assign them to customers; each template has sections (Threat prevention, Access control, Advanced capabilities, Risk and operations, Management) with switches, levels and schedules. Ruru gets the same model, but every switch maps to something the agent really enforces today.

## 1. Model
1. A policy template is a named, versioned set of settings owned by the installation (the MSP). Built in: Ruru Recommended (default), Ruru Strict, Monitor only. Built in templates are read only; MSPs copy and edit.
2. Assignment: each Client has one template; a single device may override with another template (servers, kiosks). Effective policy is the device override, else the Client template. Device groups are deferred until after launch.
3. Every change is a new version with a diff, an audit row and Roll back.
4. Policies are signed: the agent applies a policy only when it is signed by a pinned root authenticator or a delegation from one (B-017 trust, B-018 envelope). The server alone can never weaken protection.
5. Per device and per setting the agent reports one of these states: Applied, Pending, Not effective (a prerequisite is missing, with the reason), Managed by Group Policy or Intune (read only, actual value shown), Blocked by Tamper Protection, Changed on the device, Failed (with the error).

## 2. Ownership and conflicts (never fight another tool)
1. Before applying a Defender setting the agent reads the policy hives HKLM\SOFTWARE\Policies\Microsoft\Windows Defender (Group Policy) and HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\Defender (MDM, Intune).
2. If either sets the value, Ruru does not call Set-MpPreference for it, reports Managed by Group Policy or Intune with the effective value, and the Health page still scores the effective value honestly.
3. Ruru never writes the Policies hive.
4. Tamper Protection: when a change is refused or silently ignored, the agent re-reads the value, and if it did not take, reports Blocked by Tamper Protection. Ruru never asks users to turn Tamper Protection off.

## 3. Sections and switches (Windows, Microsoft Defender and Windows features)
Threat prevention
1. Real time protection: on (locked on in Recommended and Strict).
2. Detection level: Standard, High, Highest, Zero tolerance, mapped to Defender cloud block level Default, High, High plus, Zero tolerance, with a plain sentence for each.
3. Cloud protection and automatic sample submission (safe samples only).
4. Potentially unwanted apps: block, audit, off.
5. Scheduled scans: quick daily or weekly at a set time, full weekly, signature update interval.
6. Web protection, one switch that sets both: Network Protection (covers other browsers and apps) and SmartScreen for Edge and for apps and files (SmartScreenEnabled, PreventSmartScreenPromptOverride, PreventSmartScreenPromptOverrideForFiles, EnableSmartScreenInShell). The editor states that Network Protection does not cover Edge on Windows and that SmartScreen does.
   Prerequisite checklist shown per device: Windows Pro or Enterprise, Defender is the active antivirus, real time protection, behavior monitoring and cloud protection on. Any missing item gives Not effective. No Defender for Endpoint licence is needed for blocking; portal reporting is a Microsoft feature Ruru does not use.
7. Ransomware protection (Controlled folder access): audit by default in every built in template. Block can be chosen only after 7 days of audit, with the audit hits listed so the MSP can allow apps in one click.
Hardening
8. Attack surface reduction rules, plain words, each block, audit or off. Defaults in Recommended:
   Block: credential stealing from LSASS (9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2), abuse of exploited vulnerable signed drivers (56a863a9-875e-4185-98a7-b882c64b5ce5), persistence through WMI event subscription (e6db77e5-3df2-4cf1-b95a-636979351e5b).
   Audit 7 days then offer block: executable content from email client and webmail (be9ba2d9-53ea-4cdc-84e5-9b1eeee46550).
   Audit, block only on request: Office apps creating child processes (d4f940ab-401b-4efc-aadc-ad5f3c50688a).
   Strict blocks all 5 after the audit period. The GUID list lives in one checked in file with a test against the Microsoft ASR reference.
Access control
9. Firewall: profiles on, block inbound by default, allow and block rules (B-035).
10. Device control: removable storage block, read only, allow, with time limited exceptions (B-034).
Management
11. Exclusions: paths, extensions, processes; each needs a reason and an expiry (maximum 90 days).
    Agent side floor, enforced even for a signed policy: refuse drive roots, C:\Users, C:\Windows, %TEMP%, %APPDATA%, %LOCALAPPDATA%, wildcard file names such as *.* and *.exe, and any process name without a full path.
    The agent removes expired exclusions itself using its clock floor, also when offline.
12. Tamper Protection status (reported, not set).
13. Agent interface: tray visible or hidden, who may start scans, update channel (stable, canary).
Linux (per template): posture checks, OS update checks, SSH hardening checks. Windows only switches are never shown for Linux devices.

## 4. Roadmap panel
Application control, log inspection, integrity monitoring, sandbox analysis, XDR and identity sensors are not in the editor. They appear once, in a small Roadmap panel at the bottom of the Policies page, with the planned version.

## 5. Screens
1. Policies page: templates with Clients and devices using each, version, last change, roadmap panel.
2. Template editor: sections as tabs, every switch with a help line and an InfoTip (UX-STANDARD), Summary of changes, then passkey approval (signing).
3. Client page and device drawer: which template applies and the state of each setting from section 1 item 5.

## 6. Build order for Antigravity
1. Policy template model, migration, versions, assignment API, signed envelope (server and agent).
2. Agent: ownership detection (section 2), apply and read back, states.
3. Threat prevention and Web protection settings.
4. ASR and Controlled folder access with audit periods.
5. Exclusions with the agent floor and expiry.
6. Console: Policies page, editor, Client and device states.
Each step: tests, full CI, migration tested on a disposable DB.
