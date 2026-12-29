# Ruru Security Breach Response Runbook

**Version:** 1.0  
**Effective:** 2026-12-01  
**Owner:** Security team  
**Review:** Quarterly

---

## 1. Scope and definitions

**Personal data breach:** A breach of security leading to accidental or unlawful destruction, loss, alteration, unauthorised disclosure of, or access to, personal data transmitted, stored or otherwise processed.

**Notifiable breach:** A breach likely to result in a risk to the rights and freedoms of natural persons (GDPR Art. 33, NZ Privacy Act s.113, Australian NDB scheme).

**Data controller:** Ruru Security Limited (for Ruru Cloud) or the self-hosting organisation.

---

## 2. Roles and responsibilities

| Role | Responsibility |
|------|----------------|
| **Incident Commander** (Security Lead) | Overall coordination, decision authority, external comms |
| **Technical Lead** (Platform Engineer) | Containment, forensics, evidence preservation |
| **Privacy Officer** | DPA notification, data subject comms, legal compliance |
| **Customer Success** | Affected customer notification, support coordination |
| **Engineering On-call** | System recovery, patch deployment, monitoring |

---

## 3. Detection and reporting

### 3.1 Detection sources
- Automated alerts (unusual access patterns, failed auth spikes, data exfiltration)
- Customer reports
- Security researcher disclosure (security@ruru.security)
- Internal monitoring (audit log anomalies, privilege escalation)
- Third-party notifications (hosting provider, dependencies)

### 3.2 Internal reporting
1. Any staff member suspecting a breach **must** report immediately to `#security-incidents` Slack or security@ruru.security
2. On-call engineer acknowledges within 15 minutes
3. Incident Commander assigned within 30 minutes

---

## 4. Response phases

### Phase 1: Triage (0-1 hour)
**Goal:** Confirm breach, assess severity, assemble team

| Step | Action | Owner | Deadline |
|------|--------|-------|----------|
| 1.1 | Acknowledge report, create incident ticket | On-call | 15 min |
| 1.2 | Assign Incident Commander | Security Lead | 30 min |
| 1.3 | Initial severity assessment (P1-P4) | IC + Tech Lead | 45 min |
| 1.4 | Activate war room (video call, shared doc) | IC | 1 hour |
| 1.5 | Preserve evidence (logs, memory, disk images) | Tech Lead | Ongoing |

**Severity matrix:**
| Level | Criteria | Example |
|-------|----------|---------|
| P1 (Critical) | Confirmed personal data exfiltration, ransomware, active compromise | DB dump stolen, agent C2 active |
| P2 (High) | Unauthorised access to personal data, privilege escalation | Admin account compromised |
| P3 (Medium) | Potential exposure, no confirmed access | Misconfigured S3 bucket (no data) |
| P4 (Low) | Security event, no personal data impact | Failed login attempts, port scan |

### Phase 2: Containment (1-4 hours)
**Goal:** Stop further data loss, isolate affected systems

| Step | Action | Owner |
|------|--------|-------|
| 2.1 | Revoke compromised credentials (API keys, sessions, certs) | Tech Lead |
| 2.2 | Isolate affected hosts/network segments | Tech Lead |
| 2.3 | Block malicious IPs at perimeter | Tech Lead |
| 2.4 | Rotate encryption keys if key material exposed | Tech Lead |
| 2.5 | Enable enhanced logging on all systems | Tech Lead |
| 2.6 | Document all containment actions with timestamps | IC |

### Phase 3: Investigation (4-72 hours)
**Goal:** Determine scope, root cause, affected data subjects

| Step | Action | Owner |
|------|--------|-------|
| 3.1 | Forensic timeline reconstruction | Tech Lead |
| 3.2 | Identify affected data categories and record counts | Tech Lead + Privacy Officer |
| 3.3 | Identify affected tenants/customers | Tech Lead |
| 3.4 | Root cause analysis (vulnerability, misconfiguration, insider) | Tech Lead |
| 3.5 | Legal assessment: notifiable? | Privacy Officer |
| 3.6 | Draft notification content | Privacy Officer + IC |

**Evidence preservation:**
- All logs exported to immutable storage
- Chain of custody documented
- Memory dumps of compromised hosts
- Network captures (PCAP)

### Phase 4: Notification (within 72 hours of awareness)
**Goal:** Regulatory and data subject notification

#### 4.1 Regulatory notification
| Jurisdiction | Deadline | Authority | Channel |
|--------------|----------|-----------|---------|
| EU (GDPR) | 72 hours | Lead DPA | Online portal / email |
| New Zealand | 72 hours | Privacy Commissioner | NotifyUs portal |
| Australia | 30 days | OAIC | Online form |
| Other | Per local law | Local DPA | Per local law |

**Notification must include:**
- Nature of breach
- Categories and approximate number of data subjects
- Categories and approximate number of records
- Likely consequences
- Measures taken/planned
- Contact details of DPO/Privacy Officer

#### 4.2 Data subject notification
**Required when:** High risk to rights and freedoms

| Channel | Timing | Content |
|---------|--------|---------|
| Email (primary) | Without undue delay | Plain language description, steps to protect themselves, contact for questions |
| In-console banner | Immediate | Brief alert with link to details |
| MSP notification | Parallel | Details for their customers |

**Template (email):**
```
Subject: Important: Security incident affecting your Ruru Security account

Dear [Name],

We are writing to inform you of a security incident that may have affected your data.

What happened: [Plain description]
What data: [Categories affected]
What we are doing: [Containment, investigation, remediation]
What you should do: [Password reset, monitor accounts, enable MFA]
Contact: privacy@ruru.security
```

### Phase 5: Recovery (Days 1-30)
**Goal:** Restore normal operations, verify integrity

| Step | Action | Owner |
|------|--------|-------|
| 5.1 | Deploy patches/fixes for root cause | Engineering |
| 5.2 | Restore from clean backups (verify integrity) | Engineering |
| 5.3 | Rotate all credentials (DB, API, certs, keys) | Tech Lead |
| 5.4 | Verify tenant isolation controls | Tech Lead |
| 5.5 | Penetration test of affected components | Security |
| 5.6 | Update WAF/IDS rules | Tech Lead |
| 5.7 | Gradual service restoration with monitoring | IC |

### Phase 6: Post-incident (Within 30 days)
**Goal:** Learn, improve, document

| Step | Action | Owner | Deadline |
|------|--------|-------|----------|
| 6.1 | Post-incident review meeting | All | 14 days |
| 6.2 | Root cause analysis report | Tech Lead | 21 days |
| 6.3 | Action items with owners/timelines | IC | 21 days |
| 6.4 | Update runbook, playbooks, detection rules | Security | 30 days |
| 6.5 | Board/leadership summary | IC | 30 days |
| 6.6 | Regulatory follow-up report | Privacy Officer | Per authority |

---

## 5. Communication templates

### 5.1 Internal Slack announcement
```
🚨 INCIDENT [P1/P2/P3] - [Brief title]
Incident Commander: @name
War room: [link]
Status: Investigating / Containing / Recovering
Affected: [tenants/systems]
Next update: [time]
```

### 5.2 Customer status page
- Update within 1 hour of confirmation
- Hourly updates during active incident
- Clear, non-technical language
- Link to detailed FAQ

### 5.3 MSP partner notification
- Direct email to MSP contacts
- Include tenant-specific impact
- Provide talking points for their customers

---

## 6. Forensic readiness

| Capability | Status | Notes |
|------------|--------|-------|
| Centralised logging (audit, auth, API) | ✅ | 1-year retention |
| Immutable log storage | ✅ | Write-once S3 / append-only DB |
| Network traffic capture | ⚠️ | On-demand via VPC mirroring |
| Memory forensics tooling | ✅ | Volatility, LiME agents |
| Disk imaging | ✅ | Automated snapshots |
| Chain of custody forms | ✅ | Template in `/docs/templates/` |

---

## 7. Testing and drills

| Exercise | Frequency | Participants |
|----------|-----------|--------------|
| Tabletop (scenario walkthrough) | Quarterly | All roles |
| Technical drill (containment practice) | Bi-annual | Engineering, Security |
| Full simulation (with comms) | Annual | All + leadership |
| Regulatory notification drill | Annual | Privacy Officer, Legal |

---

## 8. Key contacts

| Role | Name | Phone | Email |
|------|------|-------|-------|
| Incident Commander (primary) | | | security@ruru.security |
| Incident Commander (backup) | | | |
| Privacy Officer | | | privacy@ruru.security |
| Legal counsel | | | |
| NZ Privacy Commissioner | | | notifications@privacy.org.nz |
| Australian OAIC | | | breach@oaic.gov.au |
| EU Lead DPA | | | |

---

## 9. Appendices

### Appendix A: Breach assessment checklist
- [ ] Confirmed personal data involved?
- [ ] Categories of data identified?
- [ ] Number of data subjects estimated?
- [ ] Likely consequences assessed?
- [ ] High risk to rights/freedoms?
- [ ] Notification required?
- [ ] Authority contacted?
- [ ] Data subjects notified?
- [ ] Evidence preserved?
- [ ] Root cause identified?

### Appendix B: Evidence collection commands
```bash
# PostgreSQL audit logs
pg_dump -t audit_entries -t auth_events ruru > audit_$(date +%Y%m%d).sql

# System logs
journalctl --since "2026-12-01 00:00" > system_logs_$(date +%Y%m%d).txt

# Network connections
ss -tunap > connections_$(date +%Y%m%d).txt

# Process list
ps auxf > processes_$(date +%Y%m%d).txt
```

### Appendix C: Key rotation procedures
1. Database encryption key: `ruru-master-key rotate-db`
2. TLS certificates: `ruru-tls renew --force`
3. API keys: Regenerate via console → Settings → API keys
4. OIDC client secrets: Rotate at IdP, update in console
5. SMTP passwords: Update in console → Settings → Email

---

**Document control**
- Owner: Security Lead
- Review: Quarterly or after each incident
- Classification: Internal - Confidential
- Location: `docs/BREACH-RESPONSE.md` in repository