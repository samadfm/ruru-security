<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# B-057 Users, roles and reports (MSP side and Client side)

Status: APPROVED by Claude (product owner) on 2026-12-21, on Sam's decisions in claude/ruru-simple-product-spec.md. Rider: Devices and agents never need a user account. Console users are local accounts by default, created from the console; console access is optional; Entra, Google, Okta or OIDC is an optional add on per client and never required.

## 1. How users get in
1. One server, one URL (for example ruru.acmeit.co.nz). Every user belongs either to the MSP or to exactly 1 Client.
2. Users are created 2 ways: by hand (invite email with a link, the user sets a password and a passkey or authenticator), or by SSO (the user signs in with Microsoft, Google, Okta or OIDC and is matched or created inside the right MSP or Client, with a default role).
3. MSP staff sign in at the main URL. Client users get their own link, /c/<client-short-name>, showing the Client name and its SSO button. Optional later: <client>.ruru.acmeit.co.nz with a wildcard DNS record and certificate.
4. Agents never use user accounts: the install code is bound to 1 Client, so a device can only join that Client.

## 2. Roles
MSP side
1. Owner: everything, including server settings, release keys, billing, deleting Clients.
2. MSP admin: all Clients, users and policies; no server settings or keys.
3. Technician: assigned Clients only; devices, scans, fixes, exemptions request (owner or MSP admin approves).
4. MSP read only: assigned Clients, view and reports only.
Client side
5. Client admin: own Client only; sees devices, health, threats, reports; manages own Client users and own SSO; approves or requests fixes if the MSP allows.
6. Client read only: own Client only; dashboards and reports.

## 3. Permission matrix (V view, E edit, A approve, no entry means no access)
| Area | Owner | MSP admin | Technician | MSP read only | Client admin | Client read only |
|---|---|---|---|---|---|---|
| Server settings, keys, updates | E | V | | | | |
| MSP staff and staff SSO | E | E | | | | |
| Clients list, create, delete | E | E (no delete) | V assigned | V assigned | | |
| Client profile | E | E | V | V | E (contacts only) | V |
| Devices, health, threats | E | E | E assigned | V assigned | V | V |
| Signed fix commands | A | A | request | | request (if allowed) | |
| Exemptions | A | A | request | | request | |
| Policies and templates | E | E | V | V | V | |
| Client users and Client SSO | E | E | | | E | |
| Alerts and report recipients | E | E | E assigned | | E | |
| Reports and evidence PDF | E | E | V | V | V | V |
| MSP notes | E | E | V assigned | V assigned | | |
| Audit log | V all | V all | V assigned | | V own Client | |
Rules: every check is on the server, never only in the UI; Client roles are enforced by RLS on client_id; sensitive actions need passkey step up.

## 4. Reports (what companies ask for)
1. Monthly security report per Client (PDF and email): health score trend, devices, threats found and handled, patches, open risks and exemptions, plain English summary for the business owner.
2. Compliance evidence PDF (B-051 Pro): Essential Eight maturity view and CIS mapping (once licensed), each control with pass or fail per device, signed and dated, for insurers and auditors.
3. Device inventory export (CSV and PDF).
4. Patch status report.
5. Accepted risks register (exemptions with reason, approver, expiry).
6. Audit log export for a date range.
Scheduled reports go to the report recipients of each Client; MSP gets an all Clients summary.

## 5. Build order
1. B-056 server side (running now) and B-057 roles on the server with tests.
2. Staff roles and Client users at launch only if Sam says so; otherwise Client portal 2 to 4 weeks after launch.
3. Reports: monthly report and accepted risks first, compliance PDF with B-051 Pro.
