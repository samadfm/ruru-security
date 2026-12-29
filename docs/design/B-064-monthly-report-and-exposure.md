<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# B-064 Monthly compliance report and external exposure (dark web) monitoring

Status: draft 1, 2026-12-13, from Sam. Builds on the reports already in the code (B-057 section 4).

## 1. Monthly compliance and security report
1. Opt in per Client in Client settings, Alerts and reports: toggle, day of month (default 1st), detail level (Executive or Technical), recipients from the Client recipients table. The page lists exactly which data goes in and where it comes from.
2. Each run creates an immutable snapshot (JSON plus PDF, hashed and signed by the server) stored per Client under FORCE RLS; the Client workspace Reports tab lists every month; MSP staff and Client roles allowed by B-057 can view and download.
3. Email: sent through the MSP mail server with the Client display name and Reply To (Sam's option B) and MSP branding (B-037); the PDF is attached only if under 5 MB, otherwise a link to the portal.
4. Sections, only from signals that really exist: posture score with 30 day change, devices and inventory summary, patch and vulnerability status, Essential Eight and CIS gap snapshot, threats blocked by Defender and Linux checks, web protection blocks, accepted risks, email domain posture (SPF, DKIM, DMARC, BIMI, MX TLS), external exposure summary (section 2), plain English summary and top 3 actions.

## 2. External exposure monitoring (free and legal sources first)
Per Client verified domains (the MSP proves control with a DNS TXT record before any lookup).
1. Built in, free, no outside account: certificate transparency search for subdomains and look alike domains, DNS and email security records, public TLS certificate expiry and weak TLS on the domain's web and mail hosts.
2. Breach data, bring your own key (the MSP enters it, stored encrypted): Have I Been Pwned domain search (paid key, domain must be verified with HIBP), Hudson Rock Cavalier free infostealer lookup for the domain, LeakCheck or DeHashed connectors later.
3. Rules: every request goes through the SSRF safe client, rate limited, cached per domain (CT and DNS weekly, breach data monthly); never store or show leaked passwords, only breach name, date, data classes and number of affected accounts with email addresses masked (first letter and domain); no scraping of criminal markets; results shown on the Client Overview and in the monthly report with clear wording that sources are public breach databases.
4. Alerts: new breach for a domain, new look alike domain, certificate about to expire.