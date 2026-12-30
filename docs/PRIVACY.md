# Ruru Security Privacy Policy and Data Map

**Effective date:** 2026-12-01  
**Version:** 1.0  
**Data controller:** Ruru Security Limited (New Zealand)

---

## 1. Data we collect (minimum needed)

### 1.1 Account data
| Category | Fields | Purpose | Retention | Legal basis |
|----------|--------|---------|-----------|-------------|
| Account identity | Name, email, country, password verifier (Argon2id), passkey credentials, TOTP secret | Authentication, account recovery, security | Life of account + 30 days after deletion | Contract, legitimate interest |
| Subscription | Plan, licence status, expiry, payment provider reference | Billing, feature entitlement | Life of subscription + 7 years (tax) | Contract, legal obligation |
| Consent records | Version, kind (privacy/terms/marketing/dpa), timestamp, IP | Evidence of consent | 7 years | Legal obligation |

### 1.2 Device data
| Category | Fields | Purpose | Retention | Legal basis |
|----------|--------|---------|-----------|-------------|
| Inventory | Hostname, OS version, hardware model, agent version, installed apps & versions | Patch management, CVE matching, compliance | Life of device + 90 days | Legitimate interest |
| Protection status | Module enablement, posture score, Defender status, health checks | Security monitoring, reporting | Life of device + 90 days | Legitimate interest |
| Threat detections | File path, threat name, action taken, severity, timestamp | Incident response, reporting | 1 year | Legitimate interest |
| Web filtering (kids profiles only) | Blocked domain, category, timestamp, requesting user | Parental controls, safety | 30 days | Legitimate interest, consent |

### 1.3 Data we NEVER collect
- Browsing history beyond blocked domains
- File contents
- Keystrokes
- Screenshots
- Geolocation
- Contacts
- Password vault contents (end-to-end encrypted, we cannot access)

---

## 2. How data is protected

| Control | Implementation |
|---------|----------------|
| Transport encryption | TLS 1.3 everywhere (console, agent, API) |
| Encryption at rest | Database volume encryption + encrypted backups |
| Secrets management | Server master key (outside DB) for password pepper, TOTP, SMTP, OIDC |
| Tenant isolation | FORCE ROW LEVEL SECURITY on every tenant table with `ruru_tenant_isolation` policy |
| Staff access | Ruru staff access only with owner's time-limited consent, fully audited |
| Logs | No secrets, passwords, or tokens in logs |
| Backup encryption | All backups encrypted, tested quarterly |
| Retention enforcement | Scheduled jobs with audit trail |

---

## 3. Data subject rights (GDPR / NZ Privacy Act / Australian Privacy Act)

| Right | How to exercise |
|-------|-----------------|
| Access | Privacy Settings → Export data (JSON, 7-day download link) |
| Rectification | Privacy Settings → Update account/profile data |
| Erasure | Privacy Settings → Delete account (30-day grace period, 90-day backup erasure) |
| Restriction | Contact your administrator or Ruru support |
| Portability | Export data provides machine-readable JSON |
| Objection | Privacy Settings → Data sharing toggles |
| Automated decisions | None; all enforcement requires admin action |

---

## 4. Children's data

- Parental controls configured by family owner
- No profiling or advertising
- Kids web filtering data: domain only, 30-day retention
- Birth year optional, used only for age-appropriate defaults

---

## 5. International transfers

| Recipient | Country | Mechanism |
|-----------|---------|-----------|
| Hosting provider (self-hosted) | Customer's choice | N/A (customer controls) |
| Email provider (SMTP) | Customer's choice | Customer's contract |
| OSV.dev (CVE database) | USA | Public API, no personal data sent |
| Microsoft/Google (OIDC) | USA/EU | Standard contractual clauses |

---

## 6. Sub-processors (Ruru Cloud only)

| Sub-processor | Purpose | Location |
|---------------|---------|----------|
| Hosting provider | Server infrastructure | Per deployment |
| Email provider | Transactional email | Per deployment |

---

## 7. Retention schedule

| Data type | Retention | Deletion method |
|-----------|-----------|-----------------|
| Account data | Life of account + 30 days | Soft delete → 30-day grace → hard delete |
| Device inventory | Life of device + 90 days | Automatic after device removal |
| Threat detections | 1 year | Scheduled job |
| Web blocks (kids) | 30 days | Daily cleanup job |
| Audit logs | 7 years | Append-only, no deletion |
| Backups | 90 days after account deletion | Backup rotation |

---

## 8. Security standards

- OWASP ASVS Level 2 (web application)
- CIS Benchmarks (server hardening)
- ISO 27001-style controls (operations)
- Passkeys (WebAuthn) required for all accounts
- Argon2id password hashing with server-side pepper

---

## 9. Contact

**Privacy officer:** privacy@ruru.security  
**Data protection authority:** New Zealand Privacy Commissioner  
**Address:** Ruru Security Limited, New Zealand