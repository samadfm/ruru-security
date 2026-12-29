<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# B-098 Client users and Home product scope

Status: APPROVED by Claude (product owner) on 2026-12-21, on Sam's decisions in claude/ruru-simple-product-spec.md. Rider: Section 1.2 minimal design approved: a client scoped local user can be created from the client page with no external identity provider. Section 3.3 neutral wording approved. Email security uses the provider built in security through an API connector, no own scanner. Open questions in section 6: decided by Claude from Sam spec, record answers in the code task notes.

Owner questions after the 18 Dec upgrade:
1. Where does the owner create a login for a client's own staff (a client user who can only see that client)? The client settings page has Profile, Contact, Save but no users section. Team invites exist but it is unclear whether they can be scoped to one client.
2. The Emails tab lists an outbound mail server but there is no email security product, and there is no residential antivirus (Ruru Security Home) product in the console.
3. Several screens say Kids profile (profile, computer filter, Windows user) even where the owner is not thinking about kids; the owner finds it confusing.

This design doc addresses all three questions. No code changes except this file.

---

## 1. Client users: what exists, what is missing, proposed minimal design

### 1.1 What the code supports today

**Roles (B-057, migration 0030_b057_roles_client_portal.sql, internal/server/api/models.go, console/src/pages/TeamPage.svelte)**
- Installation-wide (MSP scope): `owner`, `msp_admin`, `technician`, `msp_read_only`. These live on `admins.role`.
- Client-scoped: `client_admin`, `analyst`, `viewer`, `escalation_partner`, `client_read_only`. These live in `admin_roles` table with `tenant_id` and `role`.
- The `admin_invites` table accepts all roles including client-scoped ones (migration 0030 lines 38-42).

**Tenant scoping in invites (console/src/pages/TeamPage.svelte, internal/server/api/router.go)**
- TeamPage allows selecting `tenant_ids` for client-scoped roles (`client_admin`, `analyst`, `viewer`, `escalation_partner`). The invite payload includes `tenant_ids` (lines 174-178).
- Step-up payload for `team.invite` includes email, role, and tenant_ids (lines 180-184).
- Server-side `withClient` middleware enforces the tenant from the URL matches one of the admin's allowed tenants (internal/server/api/router.go).

**Row Level Security (RLS)**
- Every tenant table has `tenant_id` and the `ruru_tenant_isolation` policy (e.g., `kids_profiles` migration 0042 lines 55-59).
- Client-scoped admins only see their `tenant_id` through the `ruru_tenants()` function which reads session settings set by the auth middleware.
- `client_msp_notes` table has an extra policy requiring `ruru_is_msp_scope()` (migration 0030 lines 50-64), so client roles never see MSP notes.

**Step-up (passkey) for sensitive actions**
- Team invites require passkey step-up with the canonical invite target (TeamPage.svelte lines 185, 190).
- Disabling an admin requires step-up (line 215).
- The `RequireMSPScope` middleware guards MSP-only endpoints.

**Client portal URL**
- Tenants have `short_name` for `/c/<short_name>` portal URL (migration 0030 lines 12-20).
- Client SSO (OIDC) rows have `client_id` NULL only for staff SSO; a Client provider can never give an MSP or owner role (B-056 section 5).

**What is missing for a Client user to sign in and be useful**
1. No "Users" tab in Client settings (ClientDetailPage.svelte settings tabs: profile, sites, recipients, email, reports, exposure, privacy, kids â€” no users).
2. No Client-scoped invite flow exposed in the Client workspace â€” Team page is MSP-only.
3. No Client user navigation: a Client user signing in at `/c/<short_name>` would land on the main MSP console with no Client filter applied.
4. No permission matrix enforcement in the console for Client roles (the matrix in B-057 section 3 is documented but not fully wired in UI).
5. Step-up rules for Client users: not defined. Client users should need passkey for actions that weaken protection or run code on devices (same as MSP).

### 1.2 Proposed minimal design

**New role: `client_user` (or reuse `client_admin` / `client_read_only`)**
- The existing `client_admin` and `client_read_only` roles are sufficient. No new role needed.
- `client_admin`: can manage devices, health, threats, reports, Client users, Client SSO, approve/request fixes if MSP allows.
- `client_read_only`: dashboards and reports only.

**Invite flow for Client users (MSP initiates or Client admin initiates)**
- MSP path: Team page already supports creating invites with `client_admin`/`client_read_only` role and `tenant_ids`. This works today.
- Client admin path (new): Add a "Users" sub-tab under Client settings â†’ Users and sign in. Client admin creates invite for their tenant only (tenant_ids pre-filled to current client, hidden). Passkey step-up required (same as Team page).
- Invite email sent via MSP SMTP (or copy link). The invite link lands on `/c/<short_name>/invite/<token>` which shows the Client name and lets the user set password + passkey.
- After sign-up, the user is added to `admin_roles` with the role and tenant_id.

**Console navigation for a Client user**
- Sign-in at `/c/<short_name>` â†’ sets session `ruru.client_scope = <tenant_id>` and `ruru.msp_scope = off`.
- Landing page: Client Overview (same as MSP sees for that client, but no MSP-only tabs).
- Tabs visible: Overview, Devices, Threats and patches, Health, Policies (read-only unless MSP allows edit), Activity, Client settings (sub-tabs: Profile, Alerts and reports, Email (read-only if MSP mail server), Users and sign in (if client_admin), Privacy).
- Hidden: MSP Settings, other Clients, MSP notes, Server settings, Staff and sign in (MSP), Rules and templates (MSP), Create Client.
- Breadcrumbs show "Client name / Section" not "MSP / Client name / Section".

**What a Client user can and cannot see (enforcing B-057 permission matrix)**
| Area | client_admin | client_read_only |
|---|---|---|
| Client profile | Edit contacts only | View |
| Devices, health, threats | View, request fixes | View |
| Signed fix commands | Request (if MSP allows) | No |
| Exemptions | Request | No |
| Policies and templates | View | View |
| Client users and Client SSO | Edit | View |
| Alerts and report recipients | Edit | View |
| Reports and evidence PDF | View | View |
| MSP notes | Never | Never |
| Audit log | Own Client only | Own Client only |

**Step-up needs for Client users**
- Creating/editing Client users: passkey step-up (weakens access control).
- Changing Client email settings (if own mail server allowed): passkey step-up.
- Requesting a signed fix command (quarantine restore, isolate, script): passkey step-up (B-017 rule).
- Approving an exemption: passkey step-up.
- Changing own password/passkey: passkey step-up (already required by auth flow).
- No step-up for viewing dashboards, reports, or reading settings.

---

## 2. Email security and Home protection: what exists, smallest first slice

### 2.1 Email security â€” what exists in the repo

**ADR-046 (docs/DECISIONS.md lines 375-410)** â€” Accepted by Sam, locked.
- Phase A: DNS email posture (SPF, DKIM, DMARC, MTA-STS) per Client domain. Works for every provider. Fits Community edition.
- Phase B: Read-only M365/Google Workspace/cPanel policy posture against CISA SCuBA baselines.
- Phase C: Revocable write consent with recommended presets, passkey step-up, audit, undo.
- Community edition gets Phase A + Phase B (read-only) using self-hoster's own app registration.
- Paid Cloud/Home gets Phase C (one-click consent, presets, drift alerts, monthly report).
- Permissions: No Global Admin service account. Standing access read-only (Graph Policy.Read.All, Domain.Read.All, Exchange.ManageAsApp with View-Only Organization Management role). Writes are just-in-time with customer's own delegated token (Exchange.Manage delegated scope, PKCE, single call, wiped after).

**Code that exists:**
- `internal/server/exposure/breach.go` â€” EmailDomainPostureData, breach connectors (lines 196, 357, 365, 481).
- `console/src/components/client/ExposureMonitoringSettings.svelte` â€” Domain monitoring for CT, DNS/email security, TLS, breach data (line 415).
- `server/migrations/0047_b064_external_exposure.sql` â€” Verified domains, certificate transparency, DNS/email security, TLS checks, breach connectors (line 3).
- `internal/server/api/reports.go` â€” EmailDomainPostureData used in monthly report (line 196).
- B-050 in BACKLOG.md line 88 â€” Email security phases A/B/C.

**Smallest first slice (Community edition, ships with open source launch):**
- Phase A only: DNS email posture per Client domain.
- Input: domain name (verified via DNS TXT like exposure monitoring).
- Checks: SPF record exists and is valid, DKIM selector(s) published, DMARC policy (none/quarantine/reject), MTA-STS policy.
- Output: Score per domain with plain fix steps (copy-paste DNS records).
- UI: New sub-tab under Client settings â†’ Email security (or Exposure monitoring tab).
- No API keys, no OAuth, no credentials stored. Pure DNS lookups from server.
- Linked to B-050 Phase A and ADR-046 Phase A.

### 2.2 Home protection (Ruru Security Home) â€” what exists in the repo

**Design docs:**
- B-062 (docs/design/B-062-desktop-app-and-home.md) â€” Desktop app (Windows, WebView2, Svelte UI bundled in agent) and Console Home section.
- B-063 (docs/design/B-063-home-onboarding-privacy.md) â€” Home sign-up, onboarding, privacy, legal.
- B-040 (migration 0033_b040_home_edition.sql) â€” `edition` column on tenants: 'home', 'standard', 'pro'.
- B-062 Home customers (migration 0035_b062_home_customers.sql) â€” `support_notes`, `licence_status`, `licence_expires_at`, `subscription_provider`, `subscription_reference`, email verification, sign-up rate limiting.

**Code that exists:**
- `console/src/components/HomeCustomerPortal.svelte` â€” Web portal for Home customers: Devices, Password vault (placeholder), Kids web rules (redirects to desktop app), Subscription.
- `console/src/pages/KidsProfilesPage.svelte` â€” Web filtering per Windows user (block categories, allow/block lists, SafeSearch, YouTube Restricted). Used by Home portal and Client settings Kids tab.
- `internal/server/api/models.go` â€” KidsProfile struct (line 1217): per-Windows-user web filtering rules for Home edition.
- `server/migrations/0042_b063_home_onboarding_privacy.sql` â€” kids_profiles table with RLS, consent_records, data_export_requests, account_deletion_requests, retention jobs.
- `cmd/ruru-tray/` â€” Windows tray app (no "Kids" references found).
- `internal/agent/modules/defender_module.go` â€” Manages Microsoft Defender (antivirus module).
- `internal/shield/status.go` â€” Antivirus status reporting.

**What is missing for a usable Home product in the console:**
1. Home section in MSP console (B-062 section 2): "Home customers who signed up on the website, their devices, licence status, last seen, alerts, support notes." â€” Not built.
2. Home customer web account page (B-062 section 2.2): Devices, vault, kids web rules, subscription. â€” Partially built in HomeCustomerPortal.svelte but vault not wired, kids web rules redirect to desktop app.
3. Desktop app (B-062 section 1): Native WebView2 window bundled in agent. â€” Not built.
4. Home edition licence enforcement: device limit, feature gating (no business reports, no MSP screens).
5. Pricing/billing integration (ADR-047): Starter NZD 20/mo, Home NZD 36/year.

**Smallest first slice (Community edition, self-hosted):**
- Home edition tenant type (`edition = 'home'`) already works.
- Home customer sign-up flow (website â†’ email verification â†’ tenant created with edition=home) â€” needs public sign-up endpoint with rate limiting (migration 0035 has the table and functions).
- Console: Home section showing Home tenants (filter tenants where edition='home'), with columns: Family name, Devices, Licence status, Last seen, Alerts, Support notes.
- HomeCustomerPortal.svelte already provides the family-facing portal (devices, subscription, web rules redirect). Wire the vault when desktop app exists.
- Kids web rules (parental control) already work via KidsProfilesPage and HomeCustomerPortal.
- No desktop app in first slice â€” web portal only. Desktop app is a separate milestone.

---

## 3. "Kids" / "Kids profile" wording: current locations and proposed neutral wording

### 3.1 Every place in the console and tray that says "Kids" or "Kids profile"

| File | Line | Current text | What it actually does |
|---|---|---|---|
| `console/src/components/HomeCustomerPortal.svelte` | 227 | `Kids web rules` (tab label) | Shows notice that web filtering rules are managed in the desktop app; lists what you can do there (categories per Windows user, SafeSearch, allow/block lists, view blocked requests). |
| `console/src/components/HomeCustomerPortal.svelte` | 282 | `Kids web rules` (PageHeader title) | Same as above. |
| `console/src/App.svelte` | 61, 377-380, 1002-1007 | `KidsProfilesPage` import, state vars `kidsProfilesMode`, `kidsProfilesTenantId`, `kidsProfilesTenantName`, render | Renders the KidsProfilesPage for a tenant when `kidsProfilesMode` is true. |
| `console/src/lib/api.ts` | 3334-3354 | `listKidsProfiles`, `createKidsProfile`, `getKidsProfile`, `updateKidsProfile`, `deleteKidsProfile` | API calls for kids_profiles CRUD (per Windows user web filtering rules). |
| `console/src/lib/api.ts` | 3901 | `ApiKidsProfile` interface | TypeScript type for kids profile: device_id, windows_user, display_name, birth_year, web_policy_mode, block_categories, allow_list, block_list, safe_search, youtube_restrict. |
| `console/src/pages/PrivacySettingsPage.svelte` | 38 | `Web filtering blocks (kids profiles only, retained 30 days)` | Data collection category description: web blocks are only collected for kids profiles, retained 30 days. |
| `console/src/pages/PrivacySettingsPage.svelte` | 268 | `Web filtering blocks (kids)` | Table row label for the same category. |
| `console/src/pages/KidsProfilesPage.svelte` | 5, 18, 22, 78, 102, 141, 143, 154, 160, 182, 183, 191, 192, 197, 198, 368-389 | Multiple: `Kids profiles` (title), `kids-shell`, `kids-header`, `kids-title`, `kids-subtitle`, `kids-loading`, CSS classes | Full page for managing web filtering profiles per Windows user on a device. Creates/edits/deletes profiles with block categories, allow/block lists, SafeSearch, YouTube Restricted. |
| `console/src/pages/ClientDetailPage.svelte` | 18, 71, 249, 579, 1275, 1277 | `KidsProfilesPage` import, `kids` settings tab, render | Client settings sub-tab "Kids profiles" that embeds KidsProfilesPage. |
| `internal/server/api/models.go` | 1217-1218 | `// KidsProfile represents per-Windows-user web filtering rules for Home edition.` | Go struct comment. |
| `internal/server/api/router.go` | 714-719 | Route comments: `// Kids profiles (Client-scoped, Owner/Admin).` | API route registrations for kids profiles. |
| `internal/server/api/store.go` | 449-454 | Interface methods: `CreateKidsProfile`, `GetKidsProfile`, `ListKidsProfiles`, `UpdateKidsProfile`, `DeleteKidsProfile`. | Store interface. |
| `internal/server/api/pgstore_test.go` | 622-737 | Test functions: `CreateKidsProfile`, `UpdateKidsProfile`, `DeleteKidsProfile` with tenant isolation checks. | Tests. |
| `server/migrations/0042_b063_home_onboarding_privacy.sql` | 33, 55-59 | Table `kids_profiles`, RLS policy `ruru_tenant_isolation`. | Database schema. |
| `server/migrations/0063_a2_schema_and_rls_fixes.sql` | 693, 767, 770, 776-777, 796-804 | FK fixes, birth_year CHECK constraint (1900-2100). | Schema fixes. |

**Tray (`cmd/ruru-tray/`):** No "Kids" references found.

### 3.2 What the feature actually does

The "Kids profiles" feature is **per-Windows-user web filtering**. It lets an admin define web filtering rules (block categories, allow list, block list, SafeSearch, YouTube Restricted Mode) that apply when a specific Windows user account signs in on a device. It is not limited to children â€” it can be used for any user account that needs different filtering (e.g., a guest account, a kiosk user, a work profile on a personal device).

The database column `birth_year` and the label "Kids" imply a parental control use case, but the mechanism is generic: **Windows user â†’ web filtering profile**.

### 3.3 Proposed neutral wording

| Current | Proposed | Rationale |
|---|---|---|
| "Kids profiles" (tab label, page title) | "Web filtering profiles" or "Per-user web rules" | Describes what it is, not who it is for. |
| "Kids web rules" (Home portal tab) | "Web filtering rules" | Neutral; matches the desktop app label in B-062 section 1.14 "Parental control (web categories per Windows user)". |
| "Web filtering blocks (kids profiles only, retained 30 days)" | "Web filtering blocks (per-user profiles only, retained 30 days)" | Accurate: blocks are only logged when a per-user profile is active. |
| "Web filtering blocks (kids)" | "Web filtering blocks (per-user)" | Short label for table. |
| `KidsProfile` (Go struct, API type, table name) | Keep `KidsProfile` internally (database, Go types) to avoid migration churn. Change only user-facing strings. | Database migration not warranted for a label change. Add a comment: `// Per-user web filtering profile (formerly called KidsProfile)`. |
| `kids-shell`, `kids-header`, `kids-title`, `kids-subtitle`, `kids-loading` (CSS classes) | `profiles-shell`, `profiles-header`, `profiles-title`, `profiles-subtitle`, `profiles-loading` | CSS class rename is low risk; do in the same PR as the UI text changes. |
| `kidsProfilesMode`, `kidsProfilesTenantId`, `kidsProfilesTenantName` (App.svelte state) | `profilesMode`, `profilesTenantId`, `profilesTenantName` | JS variable rename. |
| API routes `/kids-profiles` | Keep `/kids-profiles` (public API stability). Add alias `/web-filtering-profiles` later if needed. | Breaking API changes need versioning; not in scope for this wording change. |

**Implementation note:** The wording change is a pure UI/text change. No database migration, no API contract change. Update all user-facing strings in the console (Svelte components, help texts, API type comments if they appear in generated docs). Keep internal Go struct name and database table name as `kids_profiles` to avoid a migration.

---

## 4. Summary of deliverables for this design doc

This is a design doc only (Status: DRAFT). No code changes. When approved by Sam, the following tasks can be created:

1. **Client users (B-057 completion):**
   - Add "Users and sign in" sub-tab under Client settings (ClientDetailPage).
   - Wire Client-scoped invite creation from Client settings (reuse TeamPage logic, pre-fill tenant_id).
   - Implement Client user sign-in at `/c/<short_name>` with correct session scoping.
   - Hide MSP-only navigation for Client-scoped sessions.
   - Add step-up for Client user management actions.
   - Tests for tenant isolation, role matrix, step-up, replay.

2. **Email security Phase A (B-050 Phase A):**
   - DNS email posture checks (SPF, DKIM, DMARC, MTA-STS) per verified domain.
   - New sub-tab under Client settings â†’ Email security (or Exposure monitoring).
   - No credentials, pure DNS from server.
   - Tests for each check, rate limiting, caching.

3. **Home product minimal slice:**
   - Home section in MSP console (filter tenants edition='home').
   - HomeCustomerPortal already works for family-facing view.
   - Licence status display and device limit enforcement (already in migration 0035).
   - Desktop app is a separate milestone.

4. **Neutral wording for per-user web filtering:**
   - Replace all user-facing "Kids" / "Kids profile" strings with "Web filtering profiles" / "Per-user web rules" / "Web filtering rules".
   - Rename CSS classes and JS state variables in console.
   - Keep internal Go struct, database table, and API routes as-is.

---

## 5. Links to business notes

- `docs/BUSINESS.md` line 13: Community edition includes "email security" in the feature list.
- `docs/BACKLOG.md` line 88: B-050 Email security phases A/B/C.
- `docs/BACKLOG.md` line 116: B-085 Cloud-only email security (verify on real M365 tenant).
- `docs/DECISIONS.md` ADR-046: Full email security design, accepted by Sam.
- `docs/DECISIONS.md` ADR-047: Pricing (Home NZD 36/year).
- `docs/VISION.md` line 5: Email security listed as one of the split products Ruru consolidates.

---

## 6. Open questions for Sam

1. Client users: Should Client admins be able to invite other Client users, or only MSP? (Design assumes both; MSP path works today, Client admin path is new.)
2. Email security Phase A: Ship in Community edition at launch, or hold for v0.2? (Design assumes launch.)
3. Home product: Is the web portal (HomeCustomerPortal) sufficient for launch, or is the desktop app required? (Design assumes portal only for first slice.)
4. Neutral wording: Rename CSS classes and JS variables in the same PR, or separate? (Design assumes same PR for consistency.)

---
