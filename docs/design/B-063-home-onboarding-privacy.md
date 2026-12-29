<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# B-063 Home sign up, device onboarding, privacy and legal compliance

Status: APPROVED by Claude (product owner) on 2026-12-21, on Sam's decisions in claude/ruru-simple-product-spec.md. Rider: Public sign up is a server operator setting that is OFF by default; when ON it needs email verification and rate limits. A Home account sees only its own devices. Installer enrolment token is single use and expires in 60 minutes. No Microsoft, Entra, Office 365 or Google dependency or wording anywhere on the Home path. Legal text still needs a NZ lawyer before Ruru Cloud opens.

## 1. Home sign up and onboarding
1. Sign up on the website with any email (Gmail, Outlook and others) or with Sign in with Google or Microsoft. Email is verified with a single use link before anything else happens. Password at least 12 characters checked against known breached passwords (k anonymity range query, the password never leaves the browser in full), plus a passkey or authenticator app, required.
2. Each family is its own tenant under FORCE row level security, exactly like a business Client. Family owner can invite up to the plan limit of members.
3. Add a device: the account page shows a personal install link with a short install code bound to that family (the existing B-045 code, 24 hour expiry, single family). The installer joins the device to that family only.
4. Kids profiles: parental web rules apply per Windows user, chosen by the family owner.
5. Leaving: the owner can export all family data (JSON) and delete the account; devices are told to uninstall; data is erased within 30 days and from backups within 90 days.

## 2. Data we collect (minimum needed)
Account: name, email, password verifier, second factor data, plan. Device: hostname, OS version, hardware model, agent version, protection status, threats found (file path and threat name), installed apps and versions (for patching and CVEs), web blocks (domain only, kept 30 days, kids profile only). Never collected: browsing history beyond blocked domains, file contents, keystrokes, screenshots, location, contacts, vault contents (end to end encrypted).

## 3. How data is protected
TLS 1.3 everywhere; data at rest encrypted (database volume and backups); secrets with the server master key; per family isolation by RLS with tests; MSP and Ruru staff access to a family account only with the owner's time limited consent, audited; logs never hold secrets or passwords; backups encrypted and tested; retention limits enforced by scheduled jobs.

## 4. Legal and standards to follow
1. New Zealand Privacy Act 2020: the information privacy principles (collect only what is needed, tell people why, keep it secure, let them see and correct it, keep it only as long as needed, limits on overseas disclosure), and notifiable privacy breaches to the Privacy Commissioner and affected people when serious harm is likely.
2. Australian Privacy Act for Australian customers, and the EU and UK GDPR if we accept customers there (lawful basis, data subject rights, processor agreements).
3. Children: parental controls are set by the parent; no profiling or ads; kids data minimal and short lived.
4. Business customers: Ruru acts as processor for the MSP and its Clients; a data processing agreement and a public list of sub processors (hosting provider and email provider only).
5. Security standards we design against: OWASP ASVS level 2 for the web app, CIS benchmarks for our servers, ISO 27001 style controls for Ruru Cloud operations; SOC 2 or ISO certification later when revenue allows.
6. Public pages: privacy policy, terms of service, cookie notice (only essential cookies, no tracking), security page with responsible disclosure, data processing agreement, sub processor list, status page.

## 5. In the product
Privacy settings page (what is collected, download my data, delete my account), consent records with date and version of the terms, breach response runbook in docs, retention jobs with tests, and a data map in docs/PRIVACY.md.
