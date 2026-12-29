# Ruru Business Model, Editions and Payments

Owner: Claude, for Sam. Version 0.1, 2026-12-01. This is a plan, not legal or tax advice. Sam should confirm company, tax and contract details with an accountant and a lawyer before taking the first payment.

## 1. Model: open core

The core platform is free and open source under AGPL v3 (ADR-005). Businesses can self host it at no cost forever. Revenue comes from features and services that larger customers and IT providers value. This is the same model used by GitLab, Grafana, Mattermost and a password manager.

## 2. Editions

| Edition | Price | Who | What |
|---|---|---|---|
| Community | Free, AGPL v3 | Any business, self hosted | Server, agents, antivirus management, EDR, USB, web filtering, firewall, patching, email security, security score, audit, MFA |
| Business | Per device per month (price to be set from market research) | Companies that want more | Everything in Community, plus the paid features below and email support |
| Provider | Per device per month, volume tiers | IT providers and MSPs | Multi tenant console for many client companies, white label reports, client billing exports |
| Ruru Cloud (later) | Per device per month | Businesses that do not want to run a server | We host the Server for them in New Zealand or Australia |

Candidate paid features (decided later with real customer feedback, never security basics):

* Single sign on with SAML and SCIM user sync (basic OIDC SSO stays free)
* Multi tenant Provider console and white label branding
* High availability Server and longer data retention
* Advanced reports and compliance packs (for example NZ Privacy Act, ISO 27001 evidence)
* Priority support with response time commitments

Rule: protection itself is never paywalled. A free user must never be less safe because they did not pay.

## 3. How the paid code stays paid in an open source project

1. Community code lives in the main repository under AGPL v3.
2. Paid features live in a separate folder (`ee/`) under a commercial licence, compiled into the Business and Provider builds only.
3. Every outside contributor signs a Contributor Licence Agreement, so the project owner can offer both licences (ADR-022).
4. The paid features are unlocked by a licence file, not by a phone home check.

## 4. Licence keys (no internet check needed)

1. When a customer pays, our licence service creates a licence file: customer name, edition, device limit, expiry date, signed with an Ed25519 private key kept offline.
2. The admin uploads the file into Ruru Server settings.
3. The Server verifies the signature with the public key compiled into the build. No call home, works fully offline, matches our privacy rule.
4. On expiry: 30 day grace period with warnings, then paid features switch off. Protection keeps working in Community mode.

## 5. Taking payments

Recommended: **Paddle as Merchant of Record.**

* Paddle becomes the legal seller, so it collects and pays sales tax, VAT and GST in other countries for us. Without this, selling to customers in Australia, the UK, the EU or the US means registering for tax in each place.
* Paddle has a New Zealand page for NZ based software companies, and lists AdGuard among its customers.
* Cost reported for 2026: 5 percent plus USD 0.50 per transaction.
* Alternatives: Lemon Squeezy (same price, but now owned by Stripe and moving to Stripe Managed Payments), or Stripe directly (cheaper per transaction, but we handle tax ourselves).

Payment flow:

1. Customer chooses an edition on the Ruru website and pays through Paddle checkout (card, PayPal, bank options vary by country).
2. Paddle sends a signed webhook to our small licence service.
3. The licence service verifies the webhook, creates the signed licence file, and emails it to the customer.
4. Renewals, failed payment retries, invoices and refunds are handled by Paddle; our service updates or revokes licence files accordingly.
5. Paddle pays out to the company's NZ bank account.

## 6. Setup checklist for Sam

1. Form a separate New Zealand limited company to own Ruru's copyright, contracts and income. Keep the Maizura Digital Empowerment Trust for donations and free community education only, after checking with the trust's adviser what a charity may and may not do with a commercial product.
2. Register the company with Inland Revenue; register for GST if turnover will exceed the threshold, or earlier if the accountant advises.
3. Open a business bank account.
4. Apply for a Paddle account (they review the product and website first).
5. Prepare: Terms of Service, EULA for paid editions, Privacy Policy, Contributor Licence Agreement, refund policy. Have a lawyer review them.
6. Trademark search and registration for the name Ruru with IPONZ (T-010).
7. Buy a code signing certificate in the company's name (needed for Windows installers).

## 7. Donations

The Community edition shows an optional link to support the project through the Maizura Digital Empowerment Trust, subject to the trust's rules.
