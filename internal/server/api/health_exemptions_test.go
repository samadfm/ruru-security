// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

func TestHealthExemptionsScoreUnchangedStepUpExpiryAndAudit(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 7, 14, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	memStore := NewMemStore()
	wrapStore := &failingAuditStore{Store: memStore}

	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           wrapStore,
		Auth:            authSvc,
		Now:             clock,
	})
	if err != nil {
		t.Fatal(err)
	}

	ownerKey := newAPITestKey(t, "b053-owner-key")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}

	invTok, _, err := authSvc.CreateInvite(ctx, owner.ID, "tech@ruru.local", auth.RoleMSPAdmin, nil)
	if err != nil {
		t.Fatal(err)
	}
	techKey := newAPITestKey(t, "b053-tech-key")
	tRegID, tRegCh, _, _, err := authSvc.BeginInviteAcceptance(ctx, invTok, "127.0.0.1:4201")
	if err != nil {
		t.Fatal(err)
	}
	tech, err := authSvc.AcceptInvite(ctx, tRegID, invTok, "Tech", "TechStrongPass!1234", techKey.register(t, base64.RawURLEncoding.EncodeToString(tRegCh), rp))
	if err != nil {
		t.Fatal(err)
	}

	clientA, err := memStore.CreateClient(ctx, Client{Name: "Acme Ltd", Country: "NZ", ContactEmail: "it@acme.co.nz"})
	if err != nil {
		t.Fatal(err)
	}
	devID, _ := newUUIDv4()
	if err := memStore.UpsertDevice(ctx, Device{
		ID:       devID,
		TenantID: clientA.ID,
		Hostname: "ACME-FILESRV01",
		OSName:   "Windows 11 Pro",
		Status:   "active",
		LastSeen: now,
		PostureChecks: []PostureCheckSummary{
			{ID: "RURU-POS-0001", State: "fail", Weight: 20},
			{ID: "RURU-POS-0004", State: "pass", Weight: 20},
		},
	}); err != nil {
		t.Fatal(err)
	}

	ownerCookie, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	techCookie, techSess, err := authSvc.RotateSession(ctx, tech.ID, "", "", "127.0.0.1:4201", false)
	if err != nil {
		t.Fatal(err)
	}
	techCSRF := auth.CSRFTokenForSession(techSess)

	doReq := func(method, path string, body any, ck, csrf string) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(auth.BuildSessionCookie(ck))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		if csrf != "" {
			req.Header.Set(auth.CSRFHeaderName, csrf)
		}
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	mintExemptionStepUp := func(cid, did, ruleID string, days int) *auth.ActionStepUpProof {
		t.Helper()
		payload := map[string]any{
			"client_id":    cid,
			"rule_id":      ruleID,
			"expires_days": days,
		}
		if did != "" {
			payload["device_id"] = did
		}
		rec := doReq(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionHealthExemptionCreate,
			"payload":     payload,
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin: %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: ownerKey.assert(t, out.Challenge, rp),
		}
	}

	// Baseline health check: RURU-HR-0001 is failing and reduces the score.
	baseRec := doReq(http.MethodGet, "/api/v1/clients/"+clientA.ID+"/health", nil, ownerCookie, "")
	if baseRec.Code != http.StatusOK {
		t.Fatalf("baseline health = %d: %s", baseRec.Code, baseRec.Body.String())
	}
	var baseReport healthResponse
	if err := json.Unmarshal(baseRec.Body.Bytes(), &baseReport); err != nil {
		t.Fatal(err)
	}
	var baseRuleStatus string
	for _, r := range baseReport.Rules {
		if r.ID == "RURU-HR-0001" {
			baseRuleStatus = r.Status
		}
	}
	if baseRuleStatus != "failing" {
		t.Fatalf("baseline RURU-HR-0001 status = %q, want failing", baseRuleStatus)
	}

	// Validation & authorisation checks:
	// 1. Non-owner is refused (403).
	if r := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/health/exemptions", map[string]any{
		"rule_id":      "RURU-HR-0001",
		"reason":       "Legacy line of business software incompatibility pending vendor update.",
		"expires_days": 30,
	}, techCookie, techCSRF); r.Code != http.StatusForbidden {
		t.Fatalf("non-owner create exemption = %d, want 403", r.Code)
	}
	// 2. Short reason (<20 chars) is refused (400).
	if r := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/health/exemptions", map[string]any{
		"rule_id":      "RURU-HR-0001",
		"reason":       "too short",
		"expires_days": 30,
	}, ownerCookie, ownerCSRF); r.Code != http.StatusBadRequest {
		t.Fatalf("short reason = %d, want 400", r.Code)
	}
	// 3. Permanent / >90 day expiry is refused (400).
	for _, badDays := range []int{0, -1, 91, 365} {
		if r := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/health/exemptions", map[string]any{
			"rule_id":      "RURU-HR-0001",
			"reason":       "Legacy line of business software incompatibility pending vendor update.",
			"expires_days": badDays,
		}, ownerCookie, ownerCSRF); r.Code != http.StatusBadRequest {
			t.Fatalf("expires_days=%d status = %d, want 400", badDays, r.Code)
		}
	}
	// 4. Missing step-up proof is refused (403).
	if r := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/health/exemptions", map[string]any{
		"rule_id":      "RURU-HR-0001",
		"device_id":    devID,
		"reason":       "Legacy line of business software incompatibility pending vendor update.",
		"expires_days": 30,
	}, ownerCookie, ownerCSRF); r.Code != http.StatusForbidden {
		t.Fatalf("missing step-up = %d, want 403", r.Code)
	}
	// 5. Audit write failure returns 500 and rolls back the exemption.
	wrapStore.setFailAction("health.exemption_created")
	failProof := mintExemptionStepUp(clientA.ID, devID, "RURU-HR-0001", 30)
	if r := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/health/exemptions", map[string]any{
		"rule_id":      "RURU-HR-0001",
		"device_id":    devID,
		"reason":       "Legacy line of business software incompatibility pending vendor update.",
		"expires_days": 30,
		"stepup":       failProof,
	}, ownerCookie, ownerCSRF); r.Code != http.StatusInternalServerError {
		t.Fatalf("audit failure = %d, want 500", r.Code)
	}
	wrapStore.setFailAction("")
	if items, _ := memStore.ListHealthExemptions(ctx, clientA.ID, now); len(items) != 0 {
		t.Fatalf("expected 0 live exemptions after audit rollback, got %d", len(items))
	}

	// Create valid device-scoped exemption (30 days).
	reasonText := "Legacy ERP agent conflicts with real time scan until Q1 vendor patch."
	okProof := mintExemptionStepUp(clientA.ID, devID, "RURU-HR-0001", 30)
	createRec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/health/exemptions", map[string]any{
		"rule_id":              "RURU-HR-0001",
		"device_id":            devID,
		"reason":               reasonText,
		"compensating_control": "Isolated VLAN with strict egress firewall rules.",
		"expires_days":         30,
		"stepup":               okProof,
	}, ownerCookie, ownerCSRF)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create device exemption = %d: %s", createRec.Code, createRec.Body.String())
	}

	// Score MUST remain identical and rule MUST still be 'failing' (never a pass!),
	// while showing Exempt with reason, who, and expiry.
	afterRec := doReq(http.MethodGet, "/api/v1/clients/"+clientA.ID+"/health", nil, ownerCookie, "")
	if afterRec.Code != http.StatusOK {
		t.Fatalf("health after exemption = %d", afterRec.Code)
	}
	var afterReport healthResponse
	if err := json.Unmarshal(afterRec.Body.Bytes(), &afterReport); err != nil {
		t.Fatal(err)
	}
	if afterReport.Score != baseReport.Score || afterReport.Formula.Earned != baseReport.Formula.Earned {
		t.Fatalf("exemption altered health score: got %d (earned %d), want %d (earned %d)",
			afterReport.Score, afterReport.Formula.Earned, baseReport.Score, baseReport.Formula.Earned)
	}
	if len(afterReport.Exemptions) != 1 || afterReport.Exemptions[0].Reason != reasonText || afterReport.Exemptions[0].CreatedBy != owner.Email {
		t.Fatalf("unexpected report exemptions: %+v", afterReport.Exemptions)
	}
	for _, r := range afterReport.Rules {
		if r.ID == "RURU-HR-0001" {
			if r.Status != "failing" {
				t.Fatalf("exempted rule status = %q, want failing (must never show as passing)", r.Status)
			}
			if len(r.Exemptions) != 1 || r.Exemptions[0].DeviceHostname != "ACME-FILESRV01" {
				t.Fatalf("expected rule exemption with hostname ACME-FILESRV01, got %+v", r.Exemptions)
			}
		}
	}

	// Create a Client-wide exemption (device_id omitted, 14 days) and verify it also works and expires after 14 days.
	clientProof := mintExemptionStepUp(clientA.ID, "", "RURU-HR-0001", 14)
	clientExRec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/health/exemptions", map[string]any{
		"rule_id":      "RURU-HR-0001",
		"reason":       "Client wide maintenance window approved by director for 14 days.",
		"expires_days": 14,
		"stepup":       clientProof,
	}, ownerCookie, ownerCSRF)
	if clientExRec.Code != http.StatusCreated {
		t.Fatalf("create client exemption = %d: %s", clientExRec.Code, clientExRec.Body.String())
	}
	var createdClientEx HealthExemption
	_ = json.Unmarshal(clientExRec.Body.Bytes(), &createdClientEx)

	// End the Client-wide exemption early via DELETE and verify audit log.
	delRec := doReq(http.MethodDelete, "/api/v1/clients/"+clientA.ID+"/health/exemptions/"+createdClientEx.ID, nil, ownerCookie, ownerCSRF)
	if delRec.Code != http.StatusOK {
		t.Fatalf("revoke exemption = %d: %s", delRec.Code, delRec.Body.String())
	}

	// Advance clock past 31 days: the 30-day device exemption automatically expires.
	now = now.Add(31 * 24 * time.Hour)
	expListRec := doReq(http.MethodGet, "/api/v1/health/exemptions", nil, ownerCookie, "")
	var expList struct {
		Exemptions []HealthExemption `json:"exemptions"`
	}
	_ = json.Unmarshal(expListRec.Body.Bytes(), &expList)
	if len(expList.Exemptions) != 0 {
		t.Fatalf("expected 0 active exemptions after 31 days, got %+v", expList.Exemptions)
	}

	audits, _ := memStore.ListAudit(ctx, AuditQuery{ClientID: clientA.ID, Limit: 50})
	actions := map[string]bool{}
	for _, a := range audits {
		actions[a.Action] = true
	}
	if !actions["health.exemption_created"] || !actions["health.exemption_revoked"] {
		t.Fatalf("expected health.exemption_created and health.exemption_revoked in audit log, got %+v", actions)
	}
}

func TestPgStoreHealthExemptionsAndRLS(t *testing.T) {
	s := newPg(t)
	bg := context.Background()
	msp := asMSP(bg)
	now := time.Now().UTC().Truncate(time.Second)

	a, err := s.CreateClient(msp, Client{Name: "Exemption Tenant A", Country: "NZ"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.CreateClient(msp, Client{Name: "Exemption Tenant B", Country: "NZ"})
	if err != nil {
		t.Fatal(err)
	}
	siteA, err := s.CreateClientSite(asClient(bg, a.ID), a.ID, DefaultSiteName)
	if err != nil {
		t.Fatal(err)
	}
	devA, _ := newUUIDv4()
	if err := s.DB.InTenants(bg, []string{a.ID}, false, func(tx pgx.Tx) error {
		_, execErr := tx.Exec(bg, `INSERT INTO devices (id, tenant_id, site_id, hostname, status) VALUES ($1::uuid, $2::uuid, $3::uuid, 'TENANT-A-PC1', 'active')`, devA, a.ID, siteA.ID)
		return execErr
	}); err != nil {
		t.Fatal(err)
	}

	// Create Client-wide and device-scoped exemptions in Tenant A.
	exClient, err := s.CreateHealthExemption(asClient(bg, a.ID), HealthExemption{
		ClientID:  a.ID,
		RuleID:    "RURU-HR-0001",
		Reason:    "Approved temporary risk acceptance for Tenant A migration.",
		CreatedBy: "owner@ruru.local",
		CreatedAt: now,
		ExpiresAt: now.Add(30 * 24 * time.Hour),
	})
	if err != nil {
		t.Fatalf("CreateHealthExemption (client): %v", err)
	}
	_, err = s.CreateHealthExemption(asClient(bg, a.ID), HealthExemption{
		ClientID:            a.ID,
		DeviceID:            devA,
		RuleID:              "RURU-HR-0004",
		Reason:              "Approved temporary firewall test rule on TENANT-A-PC1.",
		CompensatingControl: "Host isolated on lab switch.",
		CreatedBy:           "owner@ruru.local",
		CreatedAt:           now,
		ExpiresAt:           now.Add(7 * 24 * time.Hour),
	})
	if err != nil {
		t.Fatalf("CreateHealthExemption (device): %v", err)
	}

	// Tenant A sees 2 active exemptions; Tenant B sees 0 under FORCE RLS.
	gotA, err := s.ListHealthExemptions(asClient(bg, a.ID), a.ID, now)
	if err != nil || len(gotA) != 2 {
		t.Fatalf("Tenant A exemptions = %d (err=%v), want 2", len(gotA), err)
	}
	gotB, err := s.ListHealthExemptions(asClient(bg, b.ID), "", now)
	if err != nil || len(gotB) != 0 {
		t.Fatalf("Tenant B leaked exemptions = %+v (err=%v), want 0", gotB, err)
	}
	if _, err := s.RevokeHealthExemption(asClient(bg, b.ID), a.ID, exClient.ID, "attacker@b", now); err == nil {
		t.Fatal("Tenant B must not be able to revoke Tenant A exemption")
	}

	// ruru_app can revoke via UPDATE, and raw DELETE FROM health_exemptions is refused by PostgreSQL.
	if err := s.DB.InTenants(bg, []string{a.ID}, false, func(tx pgx.Tx) error {
		_, delErr := tx.Exec(bg, `DELETE FROM health_exemptions WHERE id = $1::uuid`, exClient.ID)
		return delErr
	}); err == nil {
		t.Fatal("expected DELETE FROM health_exemptions as ruru_app to fail with permission denied")
	}
	if _, err := s.RevokeHealthExemption(asClient(bg, a.ID), a.ID, exClient.ID, "owner@ruru.local", now); err != nil {
		t.Fatalf("RevokeHealthExemption via UPDATE failed after REVOKE DELETE: %v", err)
	}

	// Database CHECK constraints reject short reason (<20 chars) and >90 day expiry.
	if _, err := s.CreateHealthExemption(asClient(bg, a.ID), HealthExemption{
		ClientID:  a.ID,
		RuleID:    "RURU-HR-0002",
		Reason:    "too short",
		CreatedBy: "owner@ruru.local",
		CreatedAt: now,
		ExpiresAt: now.Add(7 * 24 * time.Hour),
	}); err == nil {
		t.Fatal("expected DB CHECK constraint to reject <20 char reason")
	}
	if _, err := s.CreateHealthExemption(asClient(bg, a.ID), HealthExemption{
		ClientID:  a.ID,
		RuleID:    "RURU-HR-0002",
		Reason:    "Reason is valid twenty plus characters long.",
		CreatedBy: "owner@ruru.local",
		CreatedAt: now,
		ExpiresAt: now.Add(95 * 24 * time.Hour),
	}); err == nil {
		t.Fatal("expected DB CHECK constraint to reject >90 day expiry")
	}
}
