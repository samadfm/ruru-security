<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# B-056 Client workspace and MSP settings split

Status: revision 2, 2026-12-08, after Gemini review (docs/research/b056-review-gemini.md). Sam's open choice: section 7.

## 1. Two clear levels
Settings (MSP only), one page with a left sub menu, not 5 separate pages: MSP profile, Email (MSP mail server), Staff and sign in (staff SSO cards: Microsoft Entra ID, Google Workspace, Okta, Generic OIDC), Server (addresses, agent updates, backups), Rules and templates.
Client workspace: 7 tabs: Overview, Devices, Threats and patches, Health, Policies, Activity, Client settings. Client settings has its own sub menu: Profile, Alerts and reports, Email, Users and sign in (later).

## 2. Client profile
Company: display name, legal name, NZBN, industry, website, address, phone, time zone. No logo upload: a colour monogram from the name (no image upload risk).
Contacts: primary, technical, billing (name, role, email, phone).
Sites: a Client can have sites (Auckland HQ, Warehouse, Remote); a device belongs to 1 site. Used for filters now, rules later.
Service: plan, device limit, start date, tags.
MSP notes live in a separate table that Client roles can never read; the Client API never returns them.
Device limit: enrolment past the limit goes to Pending approval and the MSP gets an alert; never a silent failure.

## 3. Alerts and reports
One recipients table per Client (name, email, which alerts, which reports, severity). Shown read only on Overview and Profile; edited only in Alerts and reports.

## 4. Email per Client
Default: the MSP mail server, with per Client display name and Reply To (for example Acme IT for ClientCo). The From address on the MSP server can only be changed by the owner.
Own mail server per Client (Sam's ask, section 7): the same 4 presets; every connection goes through the SSRF safe dialer (no loopback, link local, metadata, CGNAT or private ranges unless the owner allows a host); TLS required; Send test email max 3 per 10 minutes and only to the signed in admin; password encrypted, never returned; change needs passkey step up and is audited.

## 5. Client users and Client SSO
Client users signing in (a Client portal) comes after launch. Client SSO only matters once Client users can sign in, so it ships with the portal. When it ships: every OIDC provider row has client_id (NULL only for staff SSO); state is bound to provider and client before the code exchange; a Client provider can never give an MSP or owner role; Test sign in is a dry run that never touches cookies or sessions.

## 6. Create Client
1 clean form with 3 required fields (company name, primary contact name and email) and an optional Advanced section, then straight to the Client Overview, which shows the install code and a checklist (alerts, email, sites, policy).

## 7. Sam's choice
A. Launch with per Client mail server (section 4 full), about 1 extra day.
B. Launch with MSP mail server plus per Client name and Reply To; own mail server per Client in v0.2.
Gemini and Claude recommend B; Sam asked for A on 12-07. Default A unless Sam picks B.

## 8. Build order
1. Antigravity: migrations and API (profile fields, sites, MSP notes table, recipients table, device limit behaviour, Client email with SSRF dialer). Disposable DB tests.
2. Nemotron (UI only), reviewed by Antigravity then Claude: Settings sub menu with staff SSO cards, Client 7 tabs with Client settings sub menu, Create Client form, breadcrumbs, empty states.
3. Claude: full CI, screenshots against UX-STANDARD, upgrade build for Sam.
Later: maintenance windows per Client (with B-048), Client portal and Client SSO (v0.2).