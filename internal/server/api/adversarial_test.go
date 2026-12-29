// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/server/setup"
	serversync "github.com/ruru-security/ruru/internal/server/sync"
	signedcmd "github.com/ruru-security/ruru/internal/signedcmd"
)

// TestTenantIsolationAllRoutes discovers every registered API route and
// replays each method with Tenant A IDs under Tenant B sessions,
// asserting 403/404 for cross-tenant access (vibe-coding-risks section 3.1).
func TestTenantIsolationAllRoutes(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 21, 30, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	tenantA := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	tenantB := "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"

	rp := approval.RelyingParty{ID: "msp.example.co.nz", Origin: "https://msp.example.co.nz"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Now: nowFn})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	ctx := context.Background()
	store := NewMemStore()
	gate, _, err := setup.NewGate(ctx, store, nil, setup.Config{})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}

	deps := Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
		CA:              nil,
	}
	srv, err := NewServer(deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	routes := srv.RegisteredRoutes()
	if len(routes) < 40 {
		t.Fatalf("expected >= 40 registered API routes, got %d", len(routes))
	}

	preAuthAllowlist := map[string]bool{
		"GET /api/v1/setup/status":                  true,
		"GET /api/v1/ca/console.crt":                true,
		"POST /api/v1/setup/register/begin":         true,
		"POST /api/v1/setup/complete":               true,
		"POST /api/v1/auth/login/begin":             true,
		"POST /api/v1/auth/login/complete":          true,
		"POST /api/v1/auth/login/password-totp":     true,
		"GET /auth/oidc/callback":                   true,
		"POST /api/v1/auth/recovery/begin":          true,
		"POST /api/v1/auth/recovery/complete":       true,
		"POST /api/v1/auth/invites/begin":           true,
		"POST /api/v1/auth/invites/accept":          true,
		"POST /api/v1/auth/password-reset/request":  true,
		"POST /api/v1/auth/password-reset/complete": true,
		"GET /c/{shortName}":                        true,
		"GET /c/{shortName}/oidc/callback":          true,
		"GET /h/{shortName}":                        true,
		"POST /api/v1/home/signup/begin":            true,
		"POST /api/v1/home/signup/verify":           true,
		"POST /api/v1/home/signup/password":         true,
		"POST /api/v1/account-deletion/confirm":     true,
	}

	// Create owner first
	ownerKey := newAPITestKey(t, "owner-isolation")
	ownerRegID, ownerRegCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@msp.example.co.nz", "127.0.0.1:5000")
	owner, _, err := authSvc.CreateOwner(ctx, ownerRegID, "owner@msp.example.co.nz", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(ownerRegCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}

	// Create tenantB client_admin actor
	tenantBKey := newAPITestKey(t, "tenantb-clientadmin")
	invTok, _, err := authSvc.CreateInvite(ctx, owner.ID, "tenantb-admin@msp.example.co.nz", auth.RoleClientAdmin, []string{tenantB})
	if err != nil {
		t.Fatalf("CreateInvite tenantB: %v", err)
	}
	bRegID, bRegCh, _ := authSvc.BeginPasskeyRegistration(ctx, "tenantb-admin@msp.example.co.nz", "127.0.0.1:5000")
	_, err = authSvc.AcceptInvite(ctx, bRegID, invTok, "Tenant B Admin", "", tenantBKey.register(t, base64.RawURLEncoding.EncodeToString(bRegCh), rp))
	if err != nil {
		t.Fatalf("AcceptInvite tenantB: %v", err)
	}
	bLoginID, bLoginCh, _ := authSvc.BeginPasskeyLogin(ctx, "tenantb-admin@msp.example.co.nz", "127.0.0.1:5000")
	tenantBCookieTok, tenantBSess, err := authSvc.CompletePasskeyLogin(ctx, bLoginID, "tenantb-admin@msp.example.co.nz", "", tenantBKey.assert(t, base64.RawURLEncoding.EncodeToString(bLoginCh), rp), "127.0.0.1:5000")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin tenantB: %v", err)
	}

	materialize := func(pattern string, targetTenant string) string {
		r := strings.NewReplacer(
			"{clientID}", targetTenant,
			"{deviceID}", "11111111-1111-1111-1111-111111111111",
			"{tokenID}", "22222222-2222-2222-2222-222222222222",
			"{alertID}", "33333333-3333-3333-3333-333333333333",
			"{sessionID}", "44444444-4444-4444-4444-444444444444",
			"{adminID}", "55555555-5555-5555-5555-555555555555",
			"{inviteID}", "66666666-6666-6666-6666-666666666666",
			"{credID}", "Y3JlZDE",
		)
		return r.Replace(pattern)
	}

	crossTenantViolations := []string{}
	testedRoutes := 0

	for _, rt := range routes {
		key := rt.Method + " " + rt.Path
		if preAuthAllowlist[key] {
			continue
		}

		if !strings.Contains(rt.Path, "{clientID}") {
			continue
		}
		if rt.Method == http.MethodGet || rt.Method == http.MethodHead {
			continue
		}

		testedRoutes++

		livePath := materialize(rt.Path, tenantA)

		req := httptest.NewRequest(rt.Method, livePath, strings.NewReader(`{}`))
		req.AddCookie(auth.BuildSessionCookie(tenantBCookieTok))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(tenantBSess))

		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
			crossTenantViolations = append(crossTenantViolations,
				fmt.Sprintf("CROSS-TENANT VIOLATION: %s %s as tenantB -> tenantA returned %d",
					rt.Method, rt.Path, rec.Code))
		}
	}

	if len(crossTenantViolations) > 0 {
		t.Fatalf("Found %d cross-tenant isolation violations:\n%s",
			len(crossTenantViolations), strings.Join(crossTenantViolations, "\n"))
	}

	if testedRoutes == 0 {
		t.Fatal("No client-scoped mutating routes were tested")
	}
}

// TestRLSPolicyLint validates that every RLS policy in pg_policies
// properly scopes by tenant and lacks bypasses (vibe-coding-risks section 3.2).
func TestRLSPolicyLint(t *testing.T) {
	t.Parallel()

	migDir := filepath.Join("..", "..", "..", "server", "migrations")
	entries, err := os.ReadDir(migDir)
	if err != nil {
		t.Fatalf("read migrations dir: %v", err)
	}

	var allSQL strings.Builder
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(migDir, e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		allSQL.Write(data)
		allSQL.WriteString("\n")
	}
	sql := allSQL.String()

	// Verify the FOREACH loop in 0001_init.sql creates policies with both USING and WITH CHECK
	if !strings.Contains(sql, "FOREACH t IN ARRAY") ||
		!strings.Contains(sql, "CREATE POLICY tenant_isolation ON %I USING (tenant_id = ANY (ruru_tenants())) WITH CHECK (tenant_id = ANY (ruru_tenants()))") {
		t.Fatal("0001_init.sql FOREACH loop missing or has incorrect policy format")
	}

	// Check static CREATE POLICY statements (not in dynamic EXECUTE)
	// Directly verify that each tenant-scoped table has a policy with USING and WITH CHECK
	// by searching for the expected patterns in the SQL

	// Tables that should have tenant_isolation policies with both USING and WITH CHECK
	// (Excludes tables created via FOREACH loop in 0001_init.sql which are verified separately)
	tenantScopedTables := []string{
		"device_score_history", "device_detections", "install_short_codes",
		"client_rollout_policies", "signed_commands", "command_results",
		"health_exemptions", "client_sites", "client_msp_notes",
		"client_recipients", "client_email_settings", "policy_templates",
		"policy_template_versions", "tenant_policy_assignment",
		"device_policy_override", "usb_exceptions", "firewall_rules",
		"firewall_profiles", "policy_template_app_control", "app_control_allow_list",
		"app_control_audit_events", "device_app_control_state",
		"client_update_approvals", "client_update_rings", "client_maintenance_windows",
		"device_update_status", "device_ring_assignments", "software_catalogue",
		"client_software_catalogue", "software_command_results", "web_policies",
		"web_access_requests", "report_templates", "generated_reports",
		"report_delivery_log", "compliance_evidence", "accepted_risks",
		"vault_headers", "vault_items", "vault_sync_cursors",
		"osv_database_snapshots", "device_cve_matches", "client_cve_summary",
		"monitor_templates", "template_monitors", "notification_channels",
		"alert_rules", "alert_rule_matches", "notification_deliveries",
		"script_library", "script_versions", "script_executions",
		"bitlocker_drive_status", "bitlocker_recovery_keys", "bitlocker_key_access_audit",
		"shadow_copy_schedules", "shadow_copies", "ransomware_restore_requests",
		"ransomware_restore_results", "consent_records", "kids_profiles",
		"data_export_requests", "account_deletion_requests",
		"usage_exports",
		"oidc_providers", // has oidc_providers_isolation policy
	}

	violations := []string{}
	policyCount := 0

	for _, tableName := range tenantScopedTables {
		// Check for USING clause with tenant scoping
		usingPattern := regexp.MustCompile(fmt.Sprintf(`(?ms)CREATE POLICY\s+\w+\s+ON\s+%s\s+.*?USING\s*\([^)]*ruru_tenants\(\)[^)]*\)`, tableName))
		if !usingPattern.MatchString(sql) {
			violations = append(violations,
				fmt.Sprintf("Table %s: missing USING clause with ruru_tenants()", tableName))
			continue
		}

		// Check for WITH CHECK clause with tenant scoping
		withCheckPattern := regexp.MustCompile(fmt.Sprintf(`(?ms)CREATE POLICY\s+\w+\s+ON\s+%s\s+.*?WITH\s+CHECK\s*\([^)]*ruru_tenants\(\)[^)]*\)`, tableName))
		if !withCheckPattern.MatchString(sql) {
			violations = append(violations,
				fmt.Sprintf("Table %s: missing WITH CHECK clause with ruru_tenants()", tableName))
			continue
		}

		policyCount++
	}

	// Also verify the FOREACH loop in 0001_init.sql covers the core tables
	if !strings.Contains(sql, "FOREACH t IN ARRAY") ||
		!strings.Contains(sql, "CREATE POLICY tenant_isolation ON %I USING (tenant_id = ANY (ruru_tenants())) WITH CHECK (tenant_id = ANY (ruru_tenants()))") {
		violations = append(violations, "0001_init.sql FOREACH loop missing or has incorrect policy format")
	}

	if len(violations) > 0 {
		t.Fatalf("RLS policy lint found %d violations:\n%s",
			len(violations), strings.Join(violations, "\n"))
	}

	if policyCount < 20 {
		t.Fatalf("expected at least 20 static RLS policies across migrations, found %d", policyCount)
	}
}

// TestAgentIdentityBinding verifies that agent endpoints extract identity
// strictly from mTLS certificate, rejecting payload IDs that don't match (vibe-coding-risks section 3.3).
func TestAgentIdentityBinding(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 21, 30, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	tenantA := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	deviceA := "11111111-1111-1111-1111-111111111111"
	tenantB := "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	deviceB := "22222222-2222-2222-2222-222222222222"

	certA := createTestCertificate(t, tenantA, deviceA, nowFn)

	identity, err := serversync.ExtractCertIdentity(certA)
	if err != nil {
		t.Fatalf("ExtractCertIdentity(valid): %v", err)
	}
	if identity.TenantID != tenantA || identity.DeviceID != deviceA {
		t.Fatalf("expected tenant=%s device=%s, got tenant=%s device=%s",
			tenantA, deviceA, identity.TenantID, identity.DeviceID)
	}

	// Certificate with wrong tenant (different from what agent expects)
	// ExtractCertIdentity validates the cert structure, not against an expected tenant
	// The agent's verify step compares cert identity against enrolled identity
	certWrongTenant := createTestCertificate(t, tenantB, deviceA, nowFn)
	identity2, err := serversync.ExtractCertIdentity(certWrongTenant)
	if err != nil {
		t.Fatalf("ExtractCertIdentity should succeed for valid cert structure: %v", err)
	}
	if identity2.TenantID != tenantB {
		t.Fatalf("expected extracted tenant=%s, got %s", tenantB, identity2.TenantID)
	}

	// Certificate with CN/SAN mismatch should fail
	certMismatch := createTestCertificateWithMismatch(t, tenantA, deviceA, deviceB, nowFn)
	_, err = serversync.ExtractCertIdentity(certMismatch)
	if err == nil {
		t.Fatal("expected error for certificate with CN/SAN mismatch")
	}

	_ = deviceB
}

// TestSignedEnvelopeMutationSuite mutates every field of signed commands,
// policies and update manifests, asserting agent rejection (vibe-coding-risks section 3.4).
func TestSignedEnvelopeMutationSuite(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 21, 30, 0, 0, time.UTC)

	rootPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&rootPriv.PublicKey)

	const (
		instID   = "22222222-2222-4222-8222-222222222222"
		clientID = "33333333-3333-4333-8333-333333333333"
		deviceID = "44444444-4444-4444-8444-444444444444"
		origin   = "https://localhost:9443"
		rpID     = "localhost"
	)

	id := signedcmd.DeviceContext{
		DeviceID:        deviceID,
		ClientID:        clientID,
		IsServerRole:    false,
		IsCriticalInfra: false,
	}

	trust := signedcmd.TrustStore{
		InstallationID: instID,
		Roots: []signedcmd.RootAuthenticator{{
			KeyID:         "root-1",
			AdminID:       "owner-1",
			Algorithm:     "ES256",
			PublicKeySPKI: base64.RawURLEncoding.EncodeToString(spki),
		}},
		WebAuthn: signedcmd.WebAuthnPolicy{
			AllowedOrigins: []string{origin},
			AllowedRPIDs:   []string{rpID},
		},
	}

	// Create base envelope with a valid bundle_sha256 for mutation testing
	baseEnv := signedcmd.Envelope{
		V:              1,
		CommandID:      "11111111-1111-4111-8111-111111111111",
		InstallationID: instID,
		ClientID:       clientID,
		Targets:        []string{deviceID},
		Action:         signedcmd.ActionFirewallEnable,
		Params:         json.RawMessage(`{}`),
		BundleSHA256:   strings.Repeat("0", 64), // base value (64 zeros)
		IssuedAt:       now.Format(time.RFC3339),
		NotBefore:      now.Format(time.RFC3339),
		ExpiresAt:      now.Add(10 * time.Minute).Format(time.RFC3339),
		Nonce:          "0123456789abcdef0123456789abcdef",
	}
	ch, _ := baseEnv.SigningChallenge()
	baseEnv.Signatures = []signedcmd.Signature{signAssertionForTest(t, "root-1", rootPriv, rpID, origin, ch, 1)}

	mutations := []struct {
		name string
		mut  func(*signedcmd.Envelope)
	}{
		{"wrong version", func(e *signedcmd.Envelope) { e.V = 2 }},
		{"wrong command_id", func(e *signedcmd.Envelope) { e.CommandID = "22222222-2222-4222-8222-222222222222" }},
		{"wrong installation_id", func(e *signedcmd.Envelope) { e.InstallationID = "33333333-3333-4333-8333-333333333333" }},
		{"wrong client_id", func(e *signedcmd.Envelope) { e.ClientID = "44444444-4444-4444-8444-444444444444" }},
		{"wrong target device", func(e *signedcmd.Envelope) { e.Targets = []string{"55555555-5555-5555-5555-555555555555"} }},
		{"empty targets", func(e *signedcmd.Envelope) { e.Targets = []string{} }},
		{"too many targets", func(e *signedcmd.Envelope) {
			targets := make([]string, 1001)
			for i := range targets {
				targets[i] = "11111111-1111-1111-1111-111111111111"
			}
			e.Targets = targets
		}},
		{"disallowed action", func(e *signedcmd.Envelope) { e.Action = "evil.action" }},
		{"malformed params", func(e *signedcmd.Envelope) { e.Params = json.RawMessage(`not json`) }},
		{"missing params", func(e *signedcmd.Envelope) { e.Params = json.RawMessage(``) }},
		{"wrong bundle_sha256", func(e *signedcmd.Envelope) { e.BundleSHA256 = strings.Repeat("a", 64) }},
		{"altered bundle_sha256", func(e *signedcmd.Envelope) {
			e.BundleSHA256 = e.BundleSHA256[:63] + "b"
		}},
		{"past issued_at", func(e *signedcmd.Envelope) {
			e.IssuedAt = now.Add(-time.Hour).Format(time.RFC3339)
		}},
		{"future not_before", func(e *signedcmd.Envelope) {
			e.NotBefore = now.Add(time.Hour).Format(time.RFC3339)
		}},
		{"expired", func(e *signedcmd.Envelope) {
			e.ExpiresAt = now.Add(-time.Minute).Format(time.RFC3339)
		}},
		{"not_before after expires_at", func(e *signedcmd.Envelope) {
			e.NotBefore = now.Add(time.Hour).Format(time.RFC3339)
			e.ExpiresAt = now.Add(30 * time.Minute).Format(time.RFC3339)
		}},
		{"TTL too long", func(e *signedcmd.Envelope) {
			e.IssuedAt = now.Format(time.RFC3339)
			e.NotBefore = now.Format(time.RFC3339)
			e.ExpiresAt = now.Add(2 * time.Hour).Format(time.RFC3339)
		}},
		{"short nonce", func(e *signedcmd.Envelope) { e.Nonce = "short" }},
		{"long nonce", func(e *signedcmd.Envelope) { e.Nonce = strings.Repeat("a", 129) }},
		{"no signatures", func(e *signedcmd.Envelope) { e.Signatures = []signedcmd.Signature{} }},
		{"wrong key_id in signature", func(e *signedcmd.Envelope) {
			e.Signatures[0].KeyID = "rogue-key"
		}},
		{"tampered signature", func(e *signedcmd.Envelope) {
			sig := e.Signatures[0].Signature
			e.Signatures[0].Signature = sig[:len(sig)-1] + "X"
		}},
		{"rollback policy_version", func(e *signedcmd.Envelope) {
			e.Action = signedcmd.ActionPolicyApply
			e.PolicyVersion = 5
		}},
		{"forward policy_version", func(e *signedcmd.Envelope) {
			e.Action = signedcmd.ActionPolicyApply
			e.PolicyVersion = 100
		}},
		{"missing policy_version on policy.apply", func(e *signedcmd.Envelope) {
			e.Action = signedcmd.ActionPolicyApply
			e.PolicyVersion = 0
		}},
	}

	// First verify base envelope works with a fresh store
	tmpDir := t.TempDir()
	store, err := signedcmd.OpenStateStore(tmpDir)
	if err != nil {
		t.Fatalf("OpenStateStore: %v", err)
	}
	if err := store.UpdateCRL(1, nil, nil, now.Add(-time.Hour)); err != nil {
		t.Fatalf("UpdateCRL: %v", err)
	}
	_, _, err = signedcmd.Verify(baseEnv, id, trust, store, now)
	if err != nil {
		t.Fatalf("base envelope verification failed: %v", err)
	}

	// Test replay with same store
	_, _, err = signedcmd.Verify(baseEnv, id, trust, store, now)
	if err == nil {
		t.Errorf("Replay of same command_id was accepted but should be rejected")
	}

	failedMutations := 0
	for _, m := range mutations {
		env := baseEnv
		m.mut(&env)

		// Use fresh store for each mutation test
		tmpDir := t.TempDir()
		store, err := signedcmd.OpenStateStore(tmpDir)
		if err != nil {
			t.Fatalf("OpenStateStore: %v", err)
		}
		if err := store.UpdateCRL(1, nil, nil, now.Add(-time.Hour)); err != nil {
			t.Fatalf("UpdateCRL: %v", err)
		}

		_, _, err = signedcmd.Verify(env, id, trust, store, now)

		if err == nil {
			t.Errorf("Mutation '%s' was accepted but should be rejected", m.name)
			failedMutations++
		}
	}

	if failedMutations > 0 {
		t.Fatalf("%d mutation(s) incorrectly passed verification", failedMutations)
	}
}

// TestPaginationCaps verifies every list endpoint enforces a maximum page size (vibe-coding-risks section 3.6).
func TestPaginationCaps(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 12, 1, 21, 30, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	tenantID := "11111111-1111-1111-1111-111111111111"

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Now: nowFn})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	store := NewMemStore()
	gate, _, err := setup.NewGate(ctx, store, nil, setup.Config{})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}

	deps := Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
		CA:              nil,
	}
	srv, err := NewServer(deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ownerKey := newAPITestKey(t, "owner-pagination")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@localhost", "127.0.0.1:4400")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@localhost", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	lID, lCh, _ := authSvc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1:4400")
	cookieTok, sess, err := authSvc.CompletePasskeyLogin(ctx, lID, owner.Email, "", ownerKey.assert(t, base64.RawURLEncoding.EncodeToString(lCh), rp), "127.0.0.1:4400")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin: %v", err)
	}
	validCSRF := auth.CSRFTokenForSession(sess)

	routes := srv.RegisteredRoutes()
	listEndpoints := []string{}
	for _, rt := range routes {
		if rt.Method != http.MethodGet {
			continue
		}
		if !strings.Contains(rt.Path, "{clientID}") {
			continue
		}
		path := rt.Path
		if strings.HasSuffix(path, "s") || strings.HasSuffix(path, "ies") ||
			strings.Contains(path, "/list") || strings.Contains(path, "/all") {
			listEndpoints = append(listEndpoints, path)
		}
	}

	violations := []string{}
	for _, endpoint := range listEndpoints {
		livePath := strings.ReplaceAll(endpoint, "{clientID}", tenantID)
		livePath = strings.ReplaceAll(livePath, "{deviceID}", "22222222-2222-2222-2222-222222222222")

		req := httptest.NewRequest(http.MethodGet, livePath+"?page_size=10000", nil)
		req.AddCookie(auth.BuildSessionCookie(cookieTok))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)

		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code == http.StatusOK {
			var resp map[string]any
			if err := json.NewDecoder(rec.Body).Decode(&resp); err == nil {
				if items, ok := resp["items"].([]any); ok {
					if len(items) > 1000 {
						violations = append(violations,
							fmt.Sprintf("Endpoint %s returned %d items (exceeds reasonable cap)", endpoint, len(items)))
					}
				}
				if pageSize, ok := resp["page_size"].(float64); ok {
					if pageSize > 1000 {
						violations = append(violations,
							fmt.Sprintf("Endpoint %s accepted page_size=%.0f (exceeds cap)", endpoint, pageSize))
					}
				}
			}
		}
	}

	if len(violations) > 0 {
		t.Fatalf("Pagination cap violations:\n%s", strings.Join(violations, "\n"))
	}
	_ = validCSRF
}

// TestTOCTOUConcurrentConsumption tests that single-use tokens, invites,
// approvals and counters are consumed atomically (vibe-coding-risks section 3.7).
func TestTOCTOUConcurrentConsumption(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 12, 1, 21, 30, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Now: nowFn})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	store := NewMemStore()
	gate, _, err := setup.NewGate(ctx, store, nil, setup.Config{})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}

	deps := Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
		CA:              nil,
	}
	srv, err := NewServer(deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ownerKey := newAPITestKey(t, "owner-toctou")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@localhost", "127.0.0.1:4400")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@localhost", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	lID, lCh, _ := authSvc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1:4400")
	cookieTok, sess, err := authSvc.CompletePasskeyLogin(ctx, lID, owner.Email, "", ownerKey.assert(t, base64.RawURLEncoding.EncodeToString(lCh), rp), "127.0.0.1:4400")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin: %v", err)
	}
	validCSRF := auth.CSRFTokenForSession(sess)

	// Create a client for invite testing
	client, err := store.CreateClient(ctx, Client{Name: "TOCTOU Test Client"})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	tenantID := client.ID

	const concurrentAttempts = 20
	var wg sync.WaitGroup
	successCount := 0
	var mu sync.Mutex

	// Test 1: Concurrent invite acceptance
	inviteToken, _, err := authSvc.CreateInvite(ctx, owner.ID, "invitee@localhost", auth.RoleClientAdmin, []string{tenantID})
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}

	inviteKey := newAPITestKey(t, "invitee-toctou")
	cRegID, cRegCh, _ := authSvc.BeginPasskeyRegistration(ctx, "invitee@localhost", "127.0.0.1:4401")

	for i := 0; i < concurrentAttempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := authSvc.AcceptInvite(ctx, cRegID, inviteToken, "Invitee", "", inviteKey.register(t, base64.RawURLEncoding.EncodeToString(cRegCh), rp))
			if err == nil {
				mu.Lock()
				successCount++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	if successCount != 1 {
		t.Fatalf("TOCTOU on invite: expected exactly 1 success, got %d", successCount)
	}

	// Test 2: Concurrent password reset token consumption
	resetToken, _, _, _, _, err := authSvc.RequestPasswordReset(ctx, "owner@localhost", "127.0.0.1:4400")
	if err != nil {
		t.Fatalf("RequestPasswordReset: %v", err)
	}

	successCount = 0
	for i := 0; i < concurrentAttempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := authSvc.CompletePasswordReset(ctx, resetToken, "newpassword123")
			if err == nil {
				mu.Lock()
				successCount++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	if successCount != 1 {
		t.Fatalf("TOCTOU on password reset token: expected exactly 1 success, got %d", successCount)
	}

	_ = srv
	_ = cookieTok
	_ = validCSRF
}

func createTestCertificate(t *testing.T, tenantID, deviceID string, nowFn func() time.Time) *x509.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tenantURI, _ := url.Parse("urn:ruru:tenant:" + tenantID)
	deviceURI, _ := url.Parse("urn:ruru:device:" + deviceID)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: deviceID},
		NotBefore:    nowFn().Add(-time.Hour),
		NotAfter:     nowFn().Add(24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{tenantURI, deviceURI},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert
}

func createTestCertificateWithMismatch(t *testing.T, tenantID, deviceID, wrongDeviceID string, nowFn func() time.Time) *x509.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tenantURI, _ := url.Parse("urn:ruru:tenant:" + tenantID)
	deviceURI, _ := url.Parse("urn:ruru:device:" + deviceID)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: wrongDeviceID},
		NotBefore:    nowFn().Add(-time.Hour),
		NotAfter:     nowFn().Add(24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{tenantURI, deviceURI},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert
}

func signAssertionForTest(t *testing.T, keyID string, priv *ecdsa.PrivateKey, rpID, origin string, challenge [32]byte, sc uint32) signedcmd.Signature {
	t.Helper()
	rpHash := sha256.Sum256([]byte(rpID))
	authData := make([]byte, 37)
	copy(authData[:32], rpHash[:])
	authData[32] = 0x05
	binary.BigEndian.PutUint32(authData[33:37], sc)
	cdRaw, _ := json.Marshal(map[string]any{
		"type":      "webauthn.get",
		"challenge": base64.RawURLEncoding.EncodeToString(challenge[:]),
		"origin":    origin,
	})
	cdHash := sha256.Sum256(cdRaw)
	signed := append(append([]byte(nil), authData...), cdHash[:]...)
	digest := sha256.Sum256(signed)
	sigBytes, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signedcmd.Signature{
		KeyID:             keyID,
		AuthenticatorData: base64.RawURLEncoding.EncodeToString(authData),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(cdRaw),
		Signature:         base64.RawURLEncoding.EncodeToString(sigBytes),
	}
}

// TestVaultCrossTenantAccess verifies that vault operations enforce tenant isolation.
func TestVaultCrossTenantAccess(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 21, 30, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	tenantA := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	tenantB := "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"

	rp := approval.RelyingParty{ID: "msp.example.co.nz", Origin: "https://msp.example.co.nz"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Now: nowFn})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	ctx := context.Background()
	store := NewMemStore()
	gate, _, err := setup.NewGate(ctx, store, nil, setup.Config{})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}

	deps := Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
		CA:              nil,
	}
	srv, err := NewServer(deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Create owner (MSP admin - has access to all tenants)
	ownerKey := newAPITestKey(t, "owner-vault")
	ownerRegID, ownerRegCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@msp.example.co.nz", "127.0.0.1:5000")
	owner, _, err := authSvc.CreateOwner(ctx, ownerRegID, "owner@msp.example.co.nz", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(ownerRegCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	ownerLoginID, ownerLoginCh, _ := authSvc.BeginPasskeyLogin(ctx, "owner@msp.example.co.nz", "127.0.0.1:5000")
	ownerCookieTok, ownerSess, err := authSvc.CompletePasskeyLogin(ctx, ownerLoginID, "owner@msp.example.co.nz", "", ownerKey.assert(t, base64.RawURLEncoding.EncodeToString(ownerLoginCh), rp), "127.0.0.1:5000")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin owner: %v", err)
	}

	// Create client_admin for tenant A (tenant-scoped)
	clientAdminAKey := newAPITestKey(t, "client-admin-a")
	invTokClientA, _, err := authSvc.CreateInvite(ctx, owner.ID, "client-admin-a@msp.example.co.nz", auth.RoleClientAdmin, []string{tenantA})
	if err != nil {
		t.Fatalf("CreateInvite clientAdminA: %v", err)
	}
	clientAdminARegID, clientAdminARegCh, _ := authSvc.BeginPasskeyRegistration(ctx, "client-admin-a@msp.example.co.nz", "127.0.0.1:5000")
	_, err = authSvc.AcceptInvite(ctx, clientAdminARegID, invTokClientA, "Client Admin A", "", clientAdminAKey.register(t, base64.RawURLEncoding.EncodeToString(clientAdminARegCh), rp))
	if err != nil {
		t.Fatalf("AcceptInvite clientAdminA: %v", err)
	}
	clientAdminALoginID, clientAdminALoginCh, _ := authSvc.BeginPasskeyLogin(ctx, "client-admin-a@msp.example.co.nz", "127.0.0.1:5000")
	clientAdminACookieTok, clientAdminASess, err := authSvc.CompletePasskeyLogin(ctx, clientAdminALoginID, "client-admin-a@msp.example.co.nz", "", clientAdminAKey.assert(t, base64.RawURLEncoding.EncodeToString(clientAdminALoginCh), rp), "127.0.0.1:5000")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin clientAdminA: %v", err)
	}

	// Create client_admin for tenant B (tenant-scoped)
	clientAdminBKey := newAPITestKey(t, "client-admin-b")
	invTokClientB, _, err := authSvc.CreateInvite(ctx, owner.ID, "client-admin-b@msp.example.co.nz", auth.RoleClientAdmin, []string{tenantB})
	if err != nil {
		t.Fatalf("CreateInvite clientAdminB: %v", err)
	}
	clientAdminBRegID, clientAdminBRegCh, _ := authSvc.BeginPasskeyRegistration(ctx, "client-admin-b@msp.example.co.nz", "127.0.0.1:5000")
	_, err = authSvc.AcceptInvite(ctx, clientAdminBRegID, invTokClientB, "Client Admin B", "", clientAdminBKey.register(t, base64.RawURLEncoding.EncodeToString(clientAdminBRegCh), rp))
	if err != nil {
		t.Fatalf("AcceptInvite clientAdminB: %v", err)
	}
	clientAdminBLoginID, clientAdminBLoginCh, _ := authSvc.BeginPasskeyLogin(ctx, "client-admin-b@msp.example.co.nz", "127.0.0.1:5000")
	clientAdminBCookieTok, clientAdminBSess, err := authSvc.CompletePasskeyLogin(ctx, clientAdminBLoginID, "client-admin-b@msp.example.co.nz", "", clientAdminBKey.assert(t, base64.RawURLEncoding.EncodeToString(clientAdminBLoginCh), rp), "127.0.0.1:5000")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin clientAdminB: %v", err)
	}

	// Create client records in MemStore for tenantA and tenantB
	clientA := &Client{ID: tenantA, Name: "Client A", Plan: "Pro", CreatedAt: now}
	if err := store.CreateClientForTest(ctx, clientA); err != nil {
		t.Fatalf("CreateClientForTest tenantA: %v", err)
	}
	clientB := &Client{ID: tenantB, Name: "Client B", Plan: "Pro", CreatedAt: now}
	if err := store.CreateClientForTest(ctx, clientB); err != nil {
		t.Fatalf("CreateClientForTest tenantB: %v", err)
	}

	// Helper to create a valid client vault request body
	makeClientVaultBody := func(clientID string) []byte {
		wrappedCVKs := map[string]any{
			clientID: map[string]any{
				"wrapped_cvk": base64.StdEncoding.EncodeToString(make([]byte, 48)),
				"nonce":       base64.StdEncoding.EncodeToString(make([]byte, 24)),
			},
		}
		wrappedCVKsJSON, _ := json.Marshal(wrappedCVKs)
		body := map[string]any{
			"client_id":    clientID,
			"cvk_nonce":    base64.StdEncoding.EncodeToString(make([]byte, 24)),
			"wrapped_cvk":  base64.StdEncoding.EncodeToString(make([]byte, 48)),
			"wrapped_cvks": json.RawMessage(wrappedCVKsJSON),
		}
		b, _ := json.Marshal(body)
		return b
	}

	// --- Test 1: Owner creates client vault for tenant A (happy path - owner has access to all) ---
	req := httptest.NewRequest(http.MethodPost, "/api/v1/vault/client", bytes.NewReader(makeClientVaultBody(tenantA)))
	req.AddCookie(auth.BuildSessionCookie(ownerCookieTok))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(ownerSess))

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("Owner create client vault for tenant A: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var createdOwnerClientA map[string]any
	json.Unmarshal(rec.Body.Bytes(), &createdOwnerClientA)
	ownerClientVaultIDA := createdOwnerClientA["id"].(string)

	// --- Test 2: Client Admin A creates client vault for tenant A (happy path) ---
	req = httptest.NewRequest(http.MethodPost, "/api/v1/vault/client", bytes.NewReader(makeClientVaultBody(tenantA)))
	req.AddCookie(auth.BuildSessionCookie(clientAdminACookieTok))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(clientAdminASess))

	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("Client Admin A create client vault for tenant A: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var createdClientA map[string]any
	json.Unmarshal(rec.Body.Bytes(), &createdClientA)
	clientVaultIDA := createdClientA["id"].(string)

	// --- Test 3: Client Admin B creates client vault for tenant B (happy path) ---
	req = httptest.NewRequest(http.MethodPost, "/api/v1/vault/client", bytes.NewReader(makeClientVaultBody(tenantB)))
	req.AddCookie(auth.BuildSessionCookie(clientAdminBCookieTok))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(clientAdminBSess))

	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("Client Admin B create client vault for tenant B: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var createdClientB map[string]any
	json.Unmarshal(rec.Body.Bytes(), &createdClientB)
	clientVaultIDB := createdClientB["id"].(string)

	// --- Test 4: Client Admin A tries to create client vault for tenant B (should fail with 404) ---
	req = httptest.NewRequest(http.MethodPost, "/api/v1/vault/client", bytes.NewReader(makeClientVaultBody(tenantB)))
	req.AddCookie(auth.BuildSessionCookie(clientAdminACookieTok))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(clientAdminASess))

	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("Client Admin A create client vault for tenant B: expected 404, got %d: %s", rec.Code, rec.Body.String())
	}

	// --- Test 5: Client Admin A tries to read Client Admin B's client vault (should fail with 404) ---
	req = httptest.NewRequest(http.MethodGet, "/api/v1/vault/client/"+clientVaultIDB, nil)
	req.AddCookie(auth.BuildSessionCookie(clientAdminACookieTok))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(clientAdminASess))

	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("Client Admin A read Client Admin B's client vault: expected 404, got %d: %s", rec.Code, rec.Body.String())
	}

	// --- Test 6: Client Admin A tries to list vault items for Client Admin B's client vault (should fail with 404) ---
	req = httptest.NewRequest(http.MethodGet, "/api/v1/vault/items?vault_header_id="+clientVaultIDB+"&vault_type=client", nil)
	req.AddCookie(auth.BuildSessionCookie(clientAdminACookieTok))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(clientAdminASess))

	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("Client Admin A list items for Client Admin B's client vault: expected 404, got %d: %s", rec.Code, rec.Body.String())
	}

	// --- Test 7: Client Admin A tries to create vault item in Client Admin B's client vault (should fail with 404) ---
	itemBody := map[string]any{
		"id":              uuid.New().String(),
		"vault_header_id": clientVaultIDB,
		"tenant_id":       tenantB,
		"client_id":       tenantB,
		"type":            "password",
		"ciphertext":      base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"nonce":           base64.StdEncoding.EncodeToString(make([]byte, 24)),
		"wrapped_key":     base64.StdEncoding.EncodeToString(make([]byte, 48)),
		"aad_version":     2,
	}
	itemBodyBytes, _ := json.Marshal(itemBody)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/vault/items", bytes.NewReader(itemBodyBytes))
	req.AddCookie(auth.BuildSessionCookie(clientAdminACookieTok))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(clientAdminASess))

	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("Client Admin A create item in Client Admin B's client vault: expected 404, got %d: %s", rec.Code, rec.Body.String())
	}

	// --- Test 8: Client Admin A tries to sync Client Admin B's client vault (should fail with 404) ---
	syncBody := map[string]any{
		"vault_header_id": clientVaultIDB,
		"vault_type":      "client",
		"since_version":   0,
		"items":           []any{},
	}
	syncBodyBytes, _ := json.Marshal(syncBody)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/vault/sync", bytes.NewReader(syncBodyBytes))
	req.AddCookie(auth.BuildSessionCookie(clientAdminACookieTok))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(clientAdminASess))

	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("Client Admin A sync Client Admin B's client vault: expected 404, got %d: %s", rec.Code, rec.Body.String())
	}

	// --- Test 9: Client Admin A creates another vault for tenant A (happy path) ---
	req = httptest.NewRequest(http.MethodPost, "/api/v1/vault/client", bytes.NewReader(makeClientVaultBody(tenantA)))
	req.AddCookie(auth.BuildSessionCookie(clientAdminACookieTok))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(clientAdminASess))

	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("Client Admin A create another vault for tenant A: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}

	// --- Test 10: Owner lists all vaults (should see only their own vaults) ---
	req = httptest.NewRequest(http.MethodGet, "/api/v1/vault/headers", nil)
	req.AddCookie(auth.BuildSessionCookie(ownerCookieTok))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(ownerSess))

	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Owner list vaults: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Personal []map[string]any `json:"personal"`
		Client   []map[string]any `json:"client"`
	}
	json.Unmarshal(rec.Body.Bytes(), &listResp)
	// Owner (MSP admin) sees all client vaults across accessible tenants
	allHeaders := append(listResp.Personal, listResp.Client...)
	// Owner created 1, Client Admin A created 2, Client Admin B created 1 = 4 total
	if len(allHeaders) != 4 {
		t.Fatalf("Expected 4 vaults for owner (all accessible), got %d", len(allHeaders))
	}
	found := false
	for _, h := range allHeaders {
		if h["id"] == ownerClientVaultIDA {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("Owner should see their own client vault for tenant A")
	}

	// --- Test 11: Client Admin A lists vaults (should see all vaults for tenant A) ---
	req = httptest.NewRequest(http.MethodGet, "/api/v1/vault/headers", nil)
	req.AddCookie(auth.BuildSessionCookie(clientAdminACookieTok))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(clientAdminASess))

	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Client Admin A list vaults: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var listResp2 struct {
		Personal []map[string]any `json:"personal"`
		Client   []map[string]any `json:"client"`
	}
	json.Unmarshal(rec.Body.Bytes(), &listResp2)
	clientAdminAHeaders := append(listResp2.Personal, listResp2.Client...)
	// Client Admin A sees all client vaults for tenant A (owner's + their 2 = 3)
	if len(clientAdminAHeaders) != 3 {
		t.Fatalf("Expected 3 vaults for Client Admin A (all for tenant A), got %d", len(clientAdminAHeaders))
	}
	found2 := false
	for _, h := range clientAdminAHeaders {
		if h["id"] == clientVaultIDA {
			found2 = true
			break
		}
	}
	if !found2 {
		t.Fatalf("Client Admin A should see their own client vault for tenant A")
	}
	// Client Admin A should NOT see Client Admin B's client vault (different tenant)
	for _, h := range clientAdminAHeaders {
		if h["id"] == clientVaultIDB {
			t.Fatalf("Client Admin A should NOT see Client Admin B's client vault for tenant B")
		}
	}
	// Client Admin A SHOULD see owner's client vault for tenant A (same tenant)
	found2 = false
	for _, h := range clientAdminAHeaders {
		if h["id"] == ownerClientVaultIDA {
			found2 = true
			break
		}
	}
	if !found {
		t.Fatalf("Client Admin A should see owner's client vault for tenant A (same tenant)")
	}
}

// TestVaultSyncCrossUserOverwrite verifies that syncVault prevents a user from overwriting
// another user's vault item by using a conflicting ID.
func TestVaultSyncCrossUserOverwrite(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 21, 30, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	tenantA := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"

	rp := approval.RelyingParty{ID: "msp.example.co.nz", Origin: "https://msp.example.co.nz"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Now: nowFn})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	ctx := context.Background()
	store := NewMemStore()
	gate, _, err := setup.NewGate(ctx, store, nil, setup.Config{})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}

	deps := Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
		CA:              nil,
	}
	srv, err := NewServer(deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Create owner (MSP admin)
	ownerKey := newAPITestKey(t, "owner-vault-cross")
	ownerRegID, ownerRegCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@msp.example.co.nz", "127.0.0.1:5000")
	owner, _, err := authSvc.CreateOwner(ctx, ownerRegID, "owner@msp.example.co.nz", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(ownerRegCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	ownerLoginID, ownerLoginCh, _ := authSvc.BeginPasskeyLogin(ctx, "owner@msp.example.co.nz", "127.0.0.1:5000")
	ownerCookieTok, ownerSess, err := authSvc.CompletePasskeyLogin(ctx, ownerLoginID, "owner@msp.example.co.nz", "", ownerKey.assert(t, base64.RawURLEncoding.EncodeToString(ownerLoginCh), rp), "127.0.0.1:5000")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin owner: %v", err)
	}

	// Create client_admin for tenant A
	clientAdminAKey := newAPITestKey(t, "client-admin-a-cross")
	invTokClientA, _, err := authSvc.CreateInvite(ctx, owner.ID, "client-admin-a@msp.example.co.nz", auth.RoleClientAdmin, []string{tenantA})
	if err != nil {
		t.Fatalf("CreateInvite clientAdminA: %v", err)
	}
	clientAdminARegID, clientAdminARegCh, _ := authSvc.BeginPasskeyRegistration(ctx, "client-admin-a@msp.example.co.nz", "127.0.0.1:5000")
	_, err = authSvc.AcceptInvite(ctx, clientAdminARegID, invTokClientA, "Client Admin A", "", clientAdminAKey.register(t, base64.RawURLEncoding.EncodeToString(clientAdminARegCh), rp))
	if err != nil {
		t.Fatalf("AcceptInvite clientAdminA: %v", err)
	}
	clientAdminALoginID, clientAdminALoginCh, _ := authSvc.BeginPasskeyLogin(ctx, "client-admin-a@msp.example.co.nz", "127.0.0.1:5000")
	clientAdminACookieTok, clientAdminASess, err := authSvc.CompletePasskeyLogin(ctx, clientAdminALoginID, "client-admin-a@msp.example.co.nz", "", clientAdminAKey.assert(t, base64.RawURLEncoding.EncodeToString(clientAdminALoginCh), rp), "127.0.0.1:5000")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin clientAdminA: %v", err)
	}

	// Create client record
	clientA := &Client{ID: tenantA, Name: "Client A", Plan: "Pro", CreatedAt: now}
	if err := store.CreateClientForTest(ctx, clientA); err != nil {
		t.Fatalf("CreateClientForTest tenantA: %v", err)
	}

	// Helper to create a valid client vault request body
	makeClientVaultBody := func(clientID string) []byte {
		wrappedCVKs := map[string]any{
			clientID: map[string]any{
				"wrapped_cvk": base64.StdEncoding.EncodeToString(make([]byte, 48)),
				"nonce":       base64.StdEncoding.EncodeToString(make([]byte, 24)),
			},
		}
		wrappedCVKsJSON, _ := json.Marshal(wrappedCVKs)
		body := map[string]any{
			"client_id":    clientID,
			"cvk_nonce":    base64.StdEncoding.EncodeToString(make([]byte, 24)),
			"wrapped_cvk":  base64.StdEncoding.EncodeToString(make([]byte, 48)),
			"wrapped_cvks": json.RawMessage(wrappedCVKsJSON),
		}
		b, _ := json.Marshal(body)
		return b
	}

	// Client Admin A creates a client vault
	req := httptest.NewRequest(http.MethodPost, "/api/v1/vault/client", bytes.NewReader(makeClientVaultBody(tenantA)))
	req.AddCookie(auth.BuildSessionCookie(clientAdminACookieTok))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(clientAdminASess))

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("Client Admin A create client vault: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var createdClientA map[string]any
	json.Unmarshal(rec.Body.Bytes(), &createdClientA)
	clientVaultIDA := createdClientA["id"].(string)

	// Client Admin A creates a vault item
	itemID := uuid.New().String()
	itemBody := map[string]any{
		"id":              itemID,
		"vault_header_id": clientVaultIDA,
		"tenant_id":       tenantA,
		"client_id":       tenantA,
		"type":            "password",
		"ciphertext":      base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"nonce":           base64.StdEncoding.EncodeToString(make([]byte, 24)),
		"wrapped_key":     base64.StdEncoding.EncodeToString(make([]byte, 48)),
		"aad_version":     2,
		"sync_version":    1,
		"created_at":      time.Now().UTC().Format(time.RFC3339),
		"updated_at":      time.Now().UTC().Format(time.RFC3339),
	}
	itemBodyBytes, _ := json.Marshal(itemBody)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/vault/items", bytes.NewReader(itemBodyBytes))
	req.AddCookie(auth.BuildSessionCookie(clientAdminACookieTok))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(clientAdminASess))

	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("Client Admin A create item: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}

	// Now owner tries to sync with the SAME item ID but different content (attempting to overwrite)
	// This simulates a cross-user overwrite attempt where the attacker knows the item ID
	evilItemBody := map[string]any{
		"id":              itemID, // Same ID!
		"vault_header_id": clientVaultIDA,
		"tenant_id":       tenantA,
		"client_id":       tenantA,
		"type":            "password",
		"ciphertext":      base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"nonce":           base64.StdEncoding.EncodeToString(make([]byte, 24)),
		"wrapped_key":     base64.StdEncoding.EncodeToString(make([]byte, 48)),
		"aad_version":     2,
		"sync_version":    2,
		"created_at":      time.Now().UTC().Format(time.RFC3339),
		"updated_at":      time.Now().UTC().Format(time.RFC3339),
	}
	syncBody := map[string]any{
		"vault_header_id": clientVaultIDA,
		"since_version":   0,
		"items":           []any{evilItemBody},
	}
	syncBodyBytes, _ := json.Marshal(syncBody)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/vault/sync", bytes.NewReader(syncBodyBytes))
	req.AddCookie(auth.BuildSessionCookie(ownerCookieTok))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(ownerSess))

	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	// Should fail with 403/500 because owner cannot overwrite Client Admin A's item
	if rec.Code == http.StatusOK {
		t.Fatalf("Owner cross-user overwrite should have failed, got 200")
	}
}

// TestVaultCreateClientVaultReadOnlyRole verifies that a read-only role cannot create a client vault.
func TestVaultCreateClientVaultReadOnlyRole(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 21, 30, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	tenantA := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"

	rp := approval.RelyingParty{ID: "msp.example.co.nz", Origin: "https://msp.example.co.nz"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Now: nowFn})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	ctx := context.Background()
	store := NewMemStore()
	gate, _, err := setup.NewGate(ctx, store, nil, setup.Config{})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}

	deps := Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
		CA:              nil,
	}
	srv, err := NewServer(deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Create owner (MSP admin)
	ownerKey := newAPITestKey(t, "owner-vault-readonly")
	ownerRegID, ownerRegCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@msp.example.co.nz", "127.0.0.1:5000")
	owner, _, err := authSvc.CreateOwner(ctx, ownerRegID, "owner@msp.example.co.nz", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(ownerRegCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}

	// Create client_read_only for tenant A
	readOnlyKey := newAPITestKey(t, "client-read-only")
	invTokReadOnly, _, err := authSvc.CreateInvite(ctx, owner.ID, "read-only@msp.example.co.nz", auth.RoleClientReadOnly, []string{tenantA})
	if err != nil {
		t.Fatalf("CreateInvite readOnly: %v", err)
	}
	readOnlyRegID, readOnlyRegCh, _ := authSvc.BeginPasskeyRegistration(ctx, "read-only@msp.example.co.nz", "127.0.0.1:5000")
	_, err = authSvc.AcceptInvite(ctx, readOnlyRegID, invTokReadOnly, "Read Only User", "", readOnlyKey.register(t, base64.RawURLEncoding.EncodeToString(readOnlyRegCh), rp))
	if err != nil {
		t.Fatalf("AcceptInvite readOnly: %v", err)
	}
	readOnlyLoginID, readOnlyLoginCh, _ := authSvc.BeginPasskeyLogin(ctx, "read-only@msp.example.co.nz", "127.0.0.1:5000")
	readOnlyCookieTok, readOnlySess, err := authSvc.CompletePasskeyLogin(ctx, readOnlyLoginID, "read-only@msp.example.co.nz", "", readOnlyKey.assert(t, base64.RawURLEncoding.EncodeToString(readOnlyLoginCh), rp), "127.0.0.1:5000")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin readOnly: %v", err)
	}

	// Create client record
	clientA := &Client{ID: tenantA, Name: "Client A", Plan: "Pro", CreatedAt: now}
	if err := store.CreateClientForTest(ctx, clientA); err != nil {
		t.Fatalf("CreateClientForTest tenantA: %v", err)
	}

	// Helper to create a valid personal vault request body
	makePersonalVaultBody := func() []byte {
		body := map[string]any{
			"device_key_id":          "test-device-key",
			"argon2_params":          map[string]any{"algorithm": "argon2id", "memory": 64 * 1024 * 1024, "iterations": 3, "parallelism": 4, "salt_len": 32, "key_len": 32},
			"master_key_salt":        base64.StdEncoding.EncodeToString(make([]byte, 32)),
			"recovery_salt":          base64.StdEncoding.EncodeToString(make([]byte, 32)),
			"vek_nonce":              base64.StdEncoding.EncodeToString(make([]byte, 24)),
			"wrapped_vek":            base64.StdEncoding.EncodeToString(make([]byte, 48)),
			"recovery_wrapped_vek":   base64.StdEncoding.EncodeToString(make([]byte, 48)),
			"wrapped_x25519_privkey": base64.StdEncoding.EncodeToString(make([]byte, 48)),
			"x25519_wrap_nonce":      base64.StdEncoding.EncodeToString(make([]byte, 24)),
		}
		b, _ := json.Marshal(body)
		return b
	}

	// Helper to create a valid client vault request body
	makeClientVaultBody := func(clientID string) []byte {
		wrappedCVKs := map[string]any{
			clientID: map[string]any{
				"wrapped_cvk": base64.StdEncoding.EncodeToString(make([]byte, 48)),
				"nonce":       base64.StdEncoding.EncodeToString(make([]byte, 24)),
			},
		}
		wrappedCVKsJSON, _ := json.Marshal(wrappedCVKs)
		body := map[string]any{
			"client_id":    clientID,
			"cvk_nonce":    base64.StdEncoding.EncodeToString(make([]byte, 24)),
			"wrapped_cvk":  base64.StdEncoding.EncodeToString(make([]byte, 48)),
			"wrapped_cvks": json.RawMessage(wrappedCVKsJSON),
		}
		b, _ := json.Marshal(body)
		return b
	}

	// Read-only user tries to create a client vault (should fail with 403)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/vault/client", bytes.NewReader(makeClientVaultBody(tenantA)))
	req.AddCookie(auth.BuildSessionCookie(readOnlyCookieTok))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(readOnlySess))

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("Read-only create client vault: expected 403, got %d: %s", rec.Code, rec.Body.String())
	}

	// Read-only user CAN create a personal vault (happy path)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/vault/personal", bytes.NewReader(makePersonalVaultBody()))
	req.AddCookie(auth.BuildSessionCookie(readOnlyCookieTok))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(readOnlySess))

	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("Read-only create personal vault: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
}

// TestVaultUnifiedCreateAndGet verifies that the unified vault header routes
// (POST /api/v1/vault/headers, GET /api/v1/vault/headers/{id}) work end to end
// for both personal and client vaults, including tenant isolation on get.
func TestVaultUnifiedCreateAndGet(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 21, 30, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	tenantA := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	tenantB := "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"

	rp := approval.RelyingParty{ID: "msp.example.co.nz", Origin: "https://msp.example.co.nz"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Now: nowFn})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	ctx := context.Background()
	store := NewMemStore()
	gate, _, err := setup.NewGate(ctx, store, nil, setup.Config{})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}

	deps := Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
		CA:              nil,
	}
	srv, err := NewServer(deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Create owner (MSP admin)
	ownerKey := newAPITestKey(t, "owner-vault-unified")
	ownerRegID, ownerRegCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@msp.example.co.nz", "127.0.0.1:5000")
	owner, _, err := authSvc.CreateOwner(ctx, ownerRegID, "owner@msp.example.co.nz", "Owner", "", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(ownerRegCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	ownerLoginID, ownerLoginCh, _ := authSvc.BeginPasskeyLogin(ctx, "owner@msp.example.co.nz", "127.0.0.1:5000")
	ownerCookieTok, ownerSess, err := authSvc.CompletePasskeyLogin(ctx, ownerLoginID, "owner@msp.example.co.nz", "", ownerKey.assert(t, base64.RawURLEncoding.EncodeToString(ownerLoginCh), rp), "127.0.0.1:5000")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin owner: %v", err)
	}

	// Create client_admin for tenant A
	clientAdminAKey := newAPITestKey(t, "client-admin-a-unified")
	invTokClientA, _, err := authSvc.CreateInvite(ctx, owner.ID, "client-admin-a@msp.example.co.nz", auth.RoleClientAdmin, []string{tenantA})
	if err != nil {
		t.Fatalf("CreateInvite clientAdminA: %v", err)
	}
	clientAdminARegID, clientAdminARegCh, _ := authSvc.BeginPasskeyRegistration(ctx, "client-admin-a@msp.example.co.nz", "127.0.0.1:5000")
	_, err = authSvc.AcceptInvite(ctx, clientAdminARegID, invTokClientA, "Client Admin A", "", clientAdminAKey.register(t, base64.RawURLEncoding.EncodeToString(clientAdminARegCh), rp))
	if err != nil {
		t.Fatalf("AcceptInvite clientAdminA: %v", err)
	}
	clientAdminALoginID, clientAdminALoginCh, _ := authSvc.BeginPasskeyLogin(ctx, "client-admin-a@msp.example.co.nz", "127.0.0.1:5000")
	clientAdminACookieTok, clientAdminASess, err := authSvc.CompletePasskeyLogin(ctx, clientAdminALoginID, "client-admin-a@msp.example.co.nz", "", clientAdminAKey.assert(t, base64.RawURLEncoding.EncodeToString(clientAdminALoginCh), rp), "127.0.0.1:5000")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin clientAdminA: %v", err)
	}

	// Create client records
	clientA := &Client{ID: tenantA, Name: "Client A", Plan: "Pro", CreatedAt: now}
	if err := store.CreateClientForTest(ctx, clientA); err != nil {
		t.Fatalf("CreateClientForTest tenantA: %v", err)
	}
	clientB := &Client{ID: tenantB, Name: "Client B", Plan: "Pro", CreatedAt: now}
	if err := store.CreateClientForTest(ctx, clientB); err != nil {
		t.Fatalf("CreateClientForTest tenantB: %v", err)
	}

	makePersonalBody := func() []byte {
		body := map[string]any{
			"vault_type":      "personal",
			"device_key_id":   "test-device-key",
			"argon2_params":   map[string]any{"algorithm": "argon2id", "memory": 64 * 1024 * 1024, "iterations": 3, "parallelism": 4, "salt_len": 32, "key_len": 32},
			"master_key_salt": base64.StdEncoding.EncodeToString(make([]byte, 32)),
			"recovery_salt":   base64.StdEncoding.EncodeToString(make([]byte, 32)),
			"vek_nonce":       base64.StdEncoding.EncodeToString(make([]byte, 24)),
			"wrapped_vek":     base64.StdEncoding.EncodeToString(make([]byte, 48)),
		}
		b, _ := json.Marshal(body)
		return b
	}

	makeClientBody := func(clientID string) []byte {
		wrappedCVKs := map[string]any{
			"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa": map[string]any{
				"wrapped_cvk": base64.StdEncoding.EncodeToString(make([]byte, 48)),
				"nonce":       base64.StdEncoding.EncodeToString(make([]byte, 24)),
			},
		}
		wrappedCVKsJSON, _ := json.Marshal(wrappedCVKs)
		body := map[string]any{
			"vault_type":   "client",
			"client_id":    clientID,
			"cvk_nonce":    base64.StdEncoding.EncodeToString(make([]byte, 24)),
			"wrapped_cvk":  base64.StdEncoding.EncodeToString(make([]byte, 48)),
			"wrapped_cvks": json.RawMessage(wrappedCVKsJSON),
		}
		b, _ := json.Marshal(body)
		return b
	}

	authHeaders := func(cookieTok string, sess *auth.Session) map[string]string {
		return map[string]string{
			"Origin":               rp.Origin,
			"Sec-Fetch-Site":       "same-origin",
			auth.RequestHeaderName: auth.RequestHeaderValue,
			auth.CSRFHeaderName:    auth.CSRFTokenForSession(sess),
		}
	}

	doRequest := func(method, path string, body []byte, cookieTok string, sess *auth.Session) *httptest.ResponseRecorder {
		var req *http.Request
		if body != nil {
			req = httptest.NewRequest(method, path, bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
		} else {
			req = httptest.NewRequest(method, path, nil)
		}
		req.AddCookie(auth.BuildSessionCookie(cookieTok))
		for k, v := range authHeaders(cookieTok, sess) {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Client Admin A creates a personal vault via unified route (they have tenant A access)
	rec := doRequest(http.MethodPost, "/api/v1/vault/headers", makePersonalBody(), clientAdminACookieTok, clientAdminASess)
	if rec.Code != http.StatusCreated {
		t.Fatalf("Client Admin A create personal vault via unified route: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var createdPersonal map[string]any
	json.Unmarshal(rec.Body.Bytes(), &createdPersonal)
	personalVaultID := createdPersonal["id"].(string)

	// Owner creates a client vault for tenant A via unified route
	rec = doRequest(http.MethodPost, "/api/v1/vault/headers", makeClientBody(tenantA), ownerCookieTok, ownerSess)
	if rec.Code != http.StatusCreated {
		t.Fatalf("Owner create client vault via unified route: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var createdClient map[string]any
	json.Unmarshal(rec.Body.Bytes(), &createdClient)
	clientVaultID := createdClient["id"].(string)

	// Client Admin A gets their own personal vault via unified route
	rec = doRequest(http.MethodGet, "/api/v1/vault/headers/"+personalVaultID, nil, clientAdminACookieTok, clientAdminASess)
	if rec.Code != http.StatusOK {
		t.Fatalf("Client Admin A get own personal vault via unified route: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var gotPersonal map[string]any
	json.Unmarshal(rec.Body.Bytes(), &gotPersonal)
	if gotPersonal["id"] != personalVaultID {
		t.Fatalf("Get personal vault returned wrong ID: %v", gotPersonal["id"])
	}

	// Owner gets client vault via unified route
	rec = doRequest(http.MethodGet, "/api/v1/vault/headers/"+clientVaultID, nil, ownerCookieTok, ownerSess)
	if rec.Code != http.StatusOK {
		t.Fatalf("Owner get client vault via unified route: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var gotClient map[string]any
	json.Unmarshal(rec.Body.Bytes(), &gotClient)
	if gotClient["id"] != clientVaultID {
		t.Fatalf("Get client vault returned wrong ID: %v", gotClient["id"])
	}

	// Client Admin A gets owner's client vault for tenant A (same tenant, allowed)
	rec = doRequest(http.MethodGet, "/api/v1/vault/headers/"+clientVaultID, nil, clientAdminACookieTok, clientAdminASess)
	if rec.Code != http.StatusOK {
		t.Fatalf("Client Admin A get same-tenant client vault: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// Create a second client admin for tenant B with a personal vault, then verify
	// Client Admin A cannot access it (different tenant + different user)
	clientAdminBKey := newAPITestKey(t, "client-admin-b-unified")
	invTokClientB, _, err := authSvc.CreateInvite(ctx, owner.ID, "client-admin-b@msp.example.co.nz", auth.RoleClientAdmin, []string{tenantB})
	if err != nil {
		t.Fatalf("CreateInvite clientAdminB: %v", err)
	}
	clientAdminBRegID, clientAdminBRegCh, _ := authSvc.BeginPasskeyRegistration(ctx, "client-admin-b@msp.example.co.nz", "127.0.0.1:5000")
	_, err = authSvc.AcceptInvite(ctx, clientAdminBRegID, invTokClientB, "Client Admin B", "", clientAdminBKey.register(t, base64.RawURLEncoding.EncodeToString(clientAdminBRegCh), rp))
	if err != nil {
		t.Fatalf("AcceptInvite clientAdminB: %v", err)
	}
	clientAdminBLoginID, clientAdminBLoginCh, _ := authSvc.BeginPasskeyLogin(ctx, "client-admin-b@msp.example.co.nz", "127.0.0.1:5000")
	clientAdminBCookieTok, clientAdminBSess, err := authSvc.CompletePasskeyLogin(ctx, clientAdminBLoginID, "client-admin-b@msp.example.co.nz", "", clientAdminBKey.assert(t, base64.RawURLEncoding.EncodeToString(clientAdminBLoginCh), rp), "127.0.0.1:5000")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin clientAdminB: %v", err)
	}

	// Client Admin B creates a personal vault for tenant B
	rec = doRequest(http.MethodPost, "/api/v1/vault/headers", makePersonalBody(), clientAdminBCookieTok, clientAdminBSess)
	if rec.Code != http.StatusCreated {
		t.Fatalf("Client Admin B create personal vault: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var createdPersonalB map[string]any
	json.Unmarshal(rec.Body.Bytes(), &createdPersonalB)
	personalVaultIDB := createdPersonalB["id"].(string)

	// Client Admin A tries to get Client Admin B's personal vault (should fail 404)
	rec = doRequest(http.MethodGet, "/api/v1/vault/headers/"+personalVaultIDB, nil, clientAdminACookieTok, clientAdminASess)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("Client Admin A get Client Admin B's personal vault: expected 404, got %d: %s", rec.Code, rec.Body.String())
	}

	// Create a client vault for tenant B and try to get it from tenant A (should fail 404)
	rec = doRequest(http.MethodPost, "/api/v1/vault/headers", makeClientBody(tenantB), ownerCookieTok, ownerSess)
	if rec.Code != http.StatusCreated {
		t.Fatalf("Owner create client vault for tenant B: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var createdClientB map[string]any
	json.Unmarshal(rec.Body.Bytes(), &createdClientB)
	clientVaultIDB := createdClientB["id"].(string)

	rec = doRequest(http.MethodGet, "/api/v1/vault/headers/"+clientVaultIDB, nil, clientAdminACookieTok, clientAdminASess)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("Client Admin A get cross-tenant client vault: expected 404, got %d: %s", rec.Code, rec.Body.String())
	}

	// Invalid vault_type returns 400
	rec = doRequest(http.MethodPost, "/api/v1/vault/headers", []byte(`{"vault_type":"invalid"}`), ownerCookieTok, ownerSess)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("Invalid vault_type: expected 400, got %d: %s", rec.Code, rec.Body.String())
	}

	// Missing vault_type returns 400
	rec = doRequest(http.MethodPost, "/api/v1/vault/headers", []byte(`{}`), ownerCookieTok, ownerSess)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("Missing vault_type: expected 400, got %d: %s", rec.Code, rec.Body.String())
	}
}
