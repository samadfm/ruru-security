// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

func TestClientEmailIdentityAndOwnerOnlyMSPFromAddress(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	memStore := NewMemStore()
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           memStore,
		Auth:            authSvc,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	ownerKey := newAPITestKey(t, "email-owner-key")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCk, ownerSess, _ := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	// Create an MSP Admin and a Client Viewer.
	mspTok, _, _ := authSvc.CreateInvite(ctx, owner.ID, "msp-admin@ruru.local", auth.RoleMSPAdmin, nil)
	mspKey := newAPITestKey(t, "email-msp-key")
	mRegID, mRegCh, _, _, _ := authSvc.BeginInviteAcceptance(ctx, mspTok, "127.0.0.1:4201")
	mspAdmin, err := authSvc.AcceptInvite(ctx, mRegID, mspTok, "MSP Admin", "MSPStrongPass!1234", mspKey.register(t, base64.RawURLEncoding.EncodeToString(mRegCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	mspCk, mspSess, _ := authSvc.RotateSession(ctx, mspAdmin.ID, "", "", "127.0.0.1:4201", false)
	mspCSRF := auth.CSRFTokenForSession(mspSess)

	clientA, _ := memStore.CreateClient(ctx, Client{Name: "ClientCo Ltd", Country: "NZ"})

	vTok, _, _ := authSvc.CreateInvite(ctx, owner.ID, "viewer@clientco.co.nz", auth.RoleViewer, []string{clientA.ID})
	vKey := newAPITestKey(t, "email-viewer-key")
	vRegID, vRegCh, _, _, _ := authSvc.BeginInviteAcceptance(ctx, vTok, "127.0.0.1:4202")
	viewer, err := authSvc.AcceptInvite(ctx, vRegID, vTok, "Viewer", "ViewerStrongPass!1234", vKey.register(t, base64.RawURLEncoding.EncodeToString(vRegCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	vCk, vSess, _ := authSvc.RotateSession(ctx, viewer.ID, "", "", "127.0.0.1:4202", false)
	vCSRF := auth.CSRFTokenForSession(vSess)

	doReqAs := func(ck, csrf, method, path string, body any) *httptest.ResponseRecorder {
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

	mintSMTPStepUp := func(ck, csrf string, key *apiTestKey, cfg map[string]any) *auth.ActionStepUpProof {
		t.Helper()
		rec := doReqAs(ck, csrf, http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionSMTPConfig,
			"payload":     cfg,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin(smtp): %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: key.assert(t, out.Challenge, rp),
		}
	}

	// 1. MSP Admin CANNOT set initial From address on MSP mail server -> 403.
	initSMTP := map[string]any{
		"preset":       "microsoft365",
		"host":         "smtp.office365.com",
		"port":         587,
		"tls_mode":     "starttls",
		"username":     "alerts@acme-msp.co.nz",
		"from_name":    "Acme MSP Security",
		"from_address": "alerts@acme-msp.co.nz",
	}
	mspInitProof := mintSMTPStepUp(mspCk, mspCSRF, mspKey, initSMTP)
	if r := doReqAs(mspCk, mspCSRF, http.MethodPut, "/api/v1/settings/smtp", map[string]any{
		"preset":       "microsoft365",
		"host":         "smtp.office365.com",
		"port":         587,
		"tls_mode":     "starttls",
		"username":     "alerts@acme-msp.co.nz",
		"password":     "initial-app-pass",
		"from_name":    "Acme MSP Security",
		"from_address": "alerts@acme-msp.co.nz",
		"stepup":       mspInitProof,
	}); r.Code != http.StatusForbidden {
		t.Fatalf("MSP Admin setting initial MSP From address = %d, want 403: %s", r.Code, r.Body.String())
	}

	// 2. Owner CAN set From address on MSP mail server -> 200.
	ownerInitProof := mintSMTPStepUp(ownerCk, ownerCSRF, ownerKey, initSMTP)
	if r := doReqAs(ownerCk, ownerCSRF, http.MethodPut, "/api/v1/settings/smtp", map[string]any{
		"preset":       "microsoft365",
		"host":         "smtp.office365.com",
		"port":         587,
		"tls_mode":     "starttls",
		"username":     "alerts@acme-msp.co.nz",
		"password":     "initial-app-pass",
		"from_name":    "Acme MSP Security",
		"from_address": "alerts@acme-msp.co.nz",
		"stepup":       ownerInitProof,
	}); r.Code != http.StatusOK {
		t.Fatalf("Owner setting MSP SMTP = %d: %s", r.Code, r.Body.String())
	}

	// 3. MSP Admin CANNOT change From address (403), even with valid step-up,
	//    while MSP Admin CAN rotate password / FromName when FromAddress stays identical (200).
	changeFromSMTP := map[string]any{
		"preset":       "microsoft365",
		"host":         "smtp.office365.com",
		"port":         587,
		"tls_mode":     "starttls",
		"username":     "alerts@acme-msp.co.nz",
		"from_name":    "Acme MSP Security",
		"from_address": "different@acme-msp.co.nz",
	}
	mspChangeProof := mintSMTPStepUp(mspCk, mspCSRF, mspKey, changeFromSMTP)
	if r := doReqAs(mspCk, mspCSRF, http.MethodPut, "/api/v1/settings/smtp", map[string]any{
		"preset":       "microsoft365",
		"host":         "smtp.office365.com",
		"port":         587,
		"tls_mode":     "starttls",
		"username":     "alerts@acme-msp.co.nz",
		"from_name":    "Acme MSP Security",
		"from_address": "different@acme-msp.co.nz",
		"stepup":       mspChangeProof,
	}); r.Code != http.StatusForbidden {
		t.Fatalf("MSP Admin changing MSP From address = %d, want 403", r.Code)
	}

	sameFromSMTP := map[string]any{
		"preset":       "microsoft365",
		"host":         "smtp.office365.com",
		"port":         587,
		"tls_mode":     "starttls",
		"username":     "alerts@acme-msp.co.nz",
		"from_name":    "Acme IT Operations",
		"from_address": "alerts@acme-msp.co.nz",
	}
	mspRotateProof := mintSMTPStepUp(mspCk, mspCSRF, mspKey, sameFromSMTP)
	if r := doReqAs(mspCk, mspCSRF, http.MethodPut, "/api/v1/settings/smtp", map[string]any{
		"preset":       "microsoft365",
		"host":         "smtp.office365.com",
		"port":         587,
		"tls_mode":     "starttls",
		"username":     "alerts@acme-msp.co.nz",
		"password":     "rotated-app-pass",
		"from_name":    "Acme IT Operations",
		"from_address": "alerts@acme-msp.co.nz",
		"stepup":       mspRotateProof,
	}); r.Code != http.StatusOK {
		t.Fatalf("MSP Admin rotating password without changing FromAddress = %d: %s", r.Code, r.Body.String())
	}

	// 4. Per-Client email identity: default inherits MSP FromName & FromAddress.
	defEmailRec := doReqAs(vCk, "", http.MethodGet, "/api/v1/clients/"+clientA.ID+"/email", nil)
	if defEmailRec.Code != http.StatusOK {
		t.Fatalf("viewer GET client email = %d: %s", defEmailRec.Code, defEmailRec.Body.String())
	}
	var defEmail ClientEmailSettings
	_ = json.Unmarshal(defEmailRec.Body.Bytes(), &defEmail)
	if defEmail.Mode != "msp" || !defEmail.MSPSMTPConfigured || defEmail.EffectiveFromName != "Acme IT Operations" || defEmail.EffectiveFromAddress != "alerts@acme-msp.co.nz" {
		t.Fatalf("unexpected default Client email settings: %+v", defEmail)
	}

	// Viewer cannot modify Client email settings (403); attempting to pass from_address on Client endpoint fails (400).
	if r := doReqAs(vCk, vCSRF, http.MethodPut, "/api/v1/clients/"+clientA.ID+"/email", map[string]any{
		"display_name": "Unauthorized",
	}); r.Code != http.StatusForbidden {
		t.Fatalf("viewer PUT client email = %d, want 403", r.Code)
	}
	if r := doReqAs(mspCk, mspCSRF, http.MethodPut, "/api/v1/clients/"+clientA.ID+"/email", map[string]any{
		"display_name": "Acme IT for ClientCo",
		"from_address": "spoof@clientco.co.nz",
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("passing from_address on Client email endpoint = %d, want 400", r.Code)
	}
	if r := doReqAs(mspCk, mspCSRF, http.MethodPut, "/api/v1/clients/"+clientA.ID+"/email", map[string]any{
		"display_name": strings.Repeat("D", 129),
		"reply_to":     "helpdesk@acme-msp.co.nz",
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("overlong display_name = %d, want 400", r.Code)
	}
	if r := doReqAs(mspCk, mspCSRF, http.MethodPut, "/api/v1/clients/"+clientA.ID+"/email", map[string]any{
		"display_name": "Acme IT for ClientCo",
		"reply_to":     "not-an-email",
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("invalid reply_to = %d, want 400", r.Code)
	}

	// Valid per-Client display_name and reply_to update effective_from_name while keeping MSP effective_from_address.
	saveEmailRec := doReqAs(mspCk, mspCSRF, http.MethodPut, "/api/v1/clients/"+clientA.ID+"/email", map[string]any{
		"display_name": "Acme IT for ClientCo",
		"reply_to":     "clientco-support@acme-msp.co.nz",
	})
	if saveEmailRec.Code != http.StatusOK {
		t.Fatalf("PUT client email = %d: %s", saveEmailRec.Code, saveEmailRec.Body.String())
	}
	var savedEmail ClientEmailSettings
	_ = json.Unmarshal(saveEmailRec.Body.Bytes(), &savedEmail)
	if savedEmail.DisplayName != "Acme IT for ClientCo" ||
		savedEmail.ReplyTo != "clientco-support@acme-msp.co.nz" ||
		savedEmail.EffectiveFromName != "Acme IT for ClientCo" ||
		savedEmail.EffectiveFromAddress != "alerts@acme-msp.co.nz" {
		t.Fatalf("saved Client email settings mismatch: %+v", savedEmail)
	}
}

func TestPgStoreClientEmailSettingsAndRLS(t *testing.T) {
	s := newPg(t)
	bg := context.Background()
	msp := asMSP(bg)
	now := time.Now().UTC().Truncate(time.Second)

	a, err := s.CreateClient(msp, Client{Name: "Email Tenant A", Country: "NZ"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.CreateClient(msp, Client{Name: "Email Tenant B", Country: "NZ"})
	if err != nil {
		t.Fatal(err)
	}

	// Default before save.
	initA, err := s.GetClientEmailSettings(asClient(bg, a.ID), a.ID)
	if err != nil || initA.DisplayName != "" || initA.ReplyTo != "" {
		t.Fatalf("initial GetClientEmailSettings = (%+v, %v)", initA, err)
	}

	// Save and read back in Tenant A; Tenant B cannot read or write Tenant A under FORCE RLS.
	saved, err := s.SaveClientEmailSettings(asClient(bg, a.ID), a.ID, "Acme IT for Tenant A", "support-a@msp.co.nz", now)
	if err != nil || saved.DisplayName != "Acme IT for Tenant A" || saved.ReplyTo != "support-a@msp.co.nz" {
		t.Fatalf("SaveClientEmailSettings = (%+v, %v)", saved, err)
	}
	if _, err := s.GetClientEmailSettings(asClient(bg, b.ID), a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Tenant B read Tenant A email settings = %v, want ErrNotFound", err)
	}
	if _, err := s.SaveClientEmailSettings(asClient(bg, b.ID), a.ID, "Tamper", "evil@b.example", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Tenant B overwrite Tenant A email settings = %v, want ErrNotFound", err)
	}
}
