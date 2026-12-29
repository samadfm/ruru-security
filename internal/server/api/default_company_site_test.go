// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
	"github.com/ruru-security/ruru/internal/server/setup"
)

func makeTestDeviceCSRPEM(t *testing.T, cn string) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cn},
	}, priv)
	if err != nil {
		t.Fatalf("CreateCertificateRequest: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func TestSingleCompanyFirstRunCreatesCompanyAndDefaultSite(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{
		RP:              rp,
		Store:           authStore,
		Now:             clock,
		BreachedChecker: auth.NewDefaultBreachedChecker(),
	})
	if err != nil {
		t.Fatalf("auth.NewService: %v", err)
	}
	memStore := NewMemStore()
	var bootstrapBuf bytes.Buffer
	gate, bootstrapCode, err := setup.NewGate(ctx, memStore, nil, setup.Config{
		PrintWriter: &bootstrapBuf,
	})
	if err != nil {
		t.Fatalf("setup.NewGate: %v", err)
	}

	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Now:             clock,
		Store:           memStore,
		SetupGate:       gate,
		Auth:            authSvc,
		InstallMode:     InstallModeSingleCompany,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// 1. Begin owner passkey registration.
	begReq := httptest.NewRequest(http.MethodPost, "/api/v1/setup/register/begin", bytes.NewBufferString(`{"email":"owner@acme.nz"}`))
	begReq.Header.Set("Origin", rp.Origin)
	begReq.Header.Set("Sec-Fetch-Site", "same-origin")
	begReq.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	begReq.Header.Set(setup.BootstrapHeaderName, bootstrapCode)
	begReq.Header.Set("Content-Type", "application/json")
	begRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(begRec, begReq)
	if begRec.Code != http.StatusOK {
		t.Fatalf("setup/register/begin = %d: %s", begRec.Code, begRec.Body.String())
	}
	var begResp struct {
		ChallengeID string `json:"challenge_id"`
		Challenge   string `json:"challenge"`
	}
	if err := json.Unmarshal(begRec.Body.Bytes(), &begResp); err != nil {
		t.Fatalf("decode begin: %v", err)
	}

	// 2. Complete setup WITHOUT specifying first_client_name.
	ownerKey := newAPITestKey(t, "single-company-owner")
	reg := ownerKey.register(t, begResp.Challenge, rp)
	completePayload, err := json.Marshal(map[string]any{
		"installation_name": "Acme Security NZ",
		"server_addresses":  []string{"https://localhost:8443"},
		"owner_email":       "owner@acme.nz",
		"owner_name":        "Sam Owner",
		"owner_password":    "OwnerStrongPass!1234",
		"challenge_id":      begResp.ChallengeID,
		"registration":      reg,
		"country":           "NZ",
	})
	if err != nil {
		t.Fatalf("marshal setup complete: %v", err)
	}
	compReq := httptest.NewRequest(http.MethodPost, "/api/v1/setup/complete", bytes.NewReader(completePayload))
	compReq.Header.Set("Origin", rp.Origin)
	compReq.Header.Set("Sec-Fetch-Site", "same-origin")
	compReq.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	compReq.Header.Set(setup.BootstrapHeaderName, bootstrapCode)
	compReq.Header.Set("Content-Type", "application/json")
	compRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(compRec, compReq)
	if compRec.Code != http.StatusCreated {
		t.Fatalf("setup/complete = %d: %s", compRec.Code, compRec.Body.String())
	}

	var compResp struct {
		SetupDone   bool       `json:"setup_done"`
		Company     Client     `json:"company"`
		FirstClient Client     `json:"first_client"`
		DefaultSite ClientSite `json:"default_site"`
	}
	if err := json.Unmarshal(compRec.Body.Bytes(), &compResp); err != nil {
		t.Fatalf("decode complete: %v", err)
	}
	if !compResp.SetupDone {
		t.Fatal("expected setup_done=true")
	}
	if compResp.Company.ID == "" || compResp.Company.Name != "Acme Security NZ" || !compResp.Company.IsSelf {
		t.Fatalf("unexpected company: %+v", compResp.Company)
	}
	if compResp.DefaultSite.ID == "" || compResp.DefaultSite.Name != DefaultSiteName || compResp.DefaultSite.ClientID != compResp.Company.ID {
		t.Fatalf("unexpected default_site: %+v", compResp.DefaultSite)
	}

	// Verify exactly 1 company and 1 Default Site exist in the store.
	clients, err := memStore.ListClients(ctx)
	if err != nil {
		t.Fatalf("ListClients: %v", err)
	}
	if len(clients) != 1 {
		t.Fatalf("expected 1 company, got %d", len(clients))
	}
	sites, err := memStore.ListClientSites(ctx, compResp.Company.ID)
	if err != nil {
		t.Fatalf("ListClientSites: %v", err)
	}
	if len(sites) != 1 || sites[0].Name != DefaultSiteName {
		t.Fatalf("expected 1 Default Site, got %+v", sites)
	}
}

func TestDeviceEnrollmentAttachesToDefaultSiteOrTokenSite(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	store := NewMemStore()
	ca, err := serverenroll.NewCA("Test Ruru CA", now)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	enroller := &serverenroll.Enroller{
		CA:    ca,
		Store: store,
		Now:   func() time.Time { return now },
	}

	company, err := store.CreateClient(ctx, Client{Name: "Acme NZ", Country: "NZ", IsSelf: true, DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	defaultSite, err := store.CreateClientSite(ctx, company.ID, DefaultSiteName)
	if err != nil {
		t.Fatalf("CreateClientSite default: %v", err)
	}
	branchSite, err := store.CreateClientSite(ctx, company.ID, "Wellington Branch")
	if err != nil {
		t.Fatalf("CreateClientSite branch: %v", err)
	}

	// 1. Enrollment with token that does NOT name a site -> attaches to Default Site.
	plainDefault, _, err := store.CreateToken(ctx, company.ID, "General token", 5, 24*time.Hour, false)
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	res1, err := enroller.Enroll(ctx, serverenroll.Request{
		Token:    plainDefault,
		CSRPEM:   makeTestDeviceCSRPEM(t, "laptop-1"),
		Hostname: "laptop-1",
	})
	if err != nil {
		t.Fatalf("Enroll default: %v", err)
	}
	dev1, err := store.GetDevice(ctx, company.ID, res1.DeviceID)
	if err != nil {
		t.Fatalf("GetDevice 1: %v", err)
	}
	if dev1.SiteID != defaultSite.ID || dev1.SiteName != DefaultSiteName {
		t.Fatalf("device 1 site = (%q, %q), want (%q, %q)", dev1.SiteID, dev1.SiteName, defaultSite.ID, DefaultSiteName)
	}

	// 2. Enrollment with token naming "Wellington Branch" -> attaches to Wellington Branch.
	plainBranch, tokBranch, err := store.CreateTokenWithSite(ctx, company.ID, "Branch token", branchSite.ID, 5, 24*time.Hour, false)
	if err != nil {
		t.Fatalf("CreateTokenWithSite: %v", err)
	}
	if tokBranch.SiteID != branchSite.ID {
		t.Fatalf("token site_id = %q, want %q", tokBranch.SiteID, branchSite.ID)
	}
	res2, err := enroller.Enroll(ctx, serverenroll.Request{
		Token:    plainBranch,
		CSRPEM:   makeTestDeviceCSRPEM(t, "laptop-2"),
		Hostname: "laptop-2",
	})
	if err != nil {
		t.Fatalf("Enroll branch: %v", err)
	}
	dev2, err := store.GetDevice(ctx, company.ID, res2.DeviceID)
	if err != nil {
		t.Fatalf("GetDevice 2: %v", err)
	}
	if dev2.SiteID != branchSite.ID || dev2.SiteName != "Wellington Branch" {
		t.Fatalf("device 2 site = (%q, %q), want (%q, %q)", dev2.SiteID, dev2.SiteName, branchSite.ID, "Wellington Branch")
	}
}

func TestSitesCRUDPasskeyStepUpAndViewerRefused(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{
		RP:              rp,
		Store:           authStore,
		Now:             clock,
		BreachedChecker: auth.NewDefaultBreachedChecker(),
	})
	if err != nil {
		t.Fatalf("auth.NewService: %v", err)
	}
	store := NewMemStore()
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Now:             clock,
		Store:           store,
		Auth:            authSvc,
		InstallMode:     InstallModeSingleCompany,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Owner with passkey.
	ownerKey := newAPITestKey(t, "sites-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@acme.nz", "127.0.0.1:4200")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration: %v", err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@acme.nz", "Owner", "OwnerStrongPass!1234",
		ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	ownerCookie, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatalf("RotateSession owner: %v", err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	company, err := store.CreateClient(ctx, Client{Name: "Acme NZ", Country: "NZ", IsSelf: true})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}

	// Viewer in the same company.
	invTok, _, err := authSvc.CreateInvite(ctx, owner.ID, "viewer@acme.nz", auth.RoleViewer, []string{company.ID})
	if err != nil {
		t.Fatalf("CreateInvite viewer: %v", err)
	}
	viewerKey := newAPITestKey(t, "sites-viewer")
	vRegID, vRegCh, _, _, err := authSvc.BeginInviteAcceptance(ctx, invTok, "127.0.0.1:4201")
	if err != nil {
		t.Fatalf("BeginInviteAcceptance: %v", err)
	}
	viewer, err := authSvc.AcceptInvite(ctx, vRegID, invTok, "Viewer", "ViewerStrongPass!1234",
		viewerKey.register(t, base64.RawURLEncoding.EncodeToString(vRegCh), rp))
	if err != nil {
		t.Fatalf("AcceptInvite: %v", err)
	}
	viewerCookie, viewerSess, err := authSvc.RotateSession(ctx, viewer.ID, "", "", "127.0.0.1:4201", false)
	if err != nil {
		t.Fatalf("RotateSession viewer: %v", err)
	}
	viewerCSRF := auth.CSRFTokenForSession(viewerSess)

	doJSON := func(method, path, cookie, csrf string, body any) *httptest.ResponseRecorder {
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.AddCookie(auth.BuildSessionCookie(cookie))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, csrf)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	mintSiteDeleteStepUp := func(siteID string) *auth.ActionStepUpProof {
		t.Helper()
		rec := doJSON(http.MethodPost, "/api/v1/auth/stepup/begin", ownerCookie, ownerCSRF, map[string]any{
			"action_type": StepUpActionSiteDelete,
			"payload": map[string]any{
				"client_id": company.ID,
				"site_id":   siteID,
			},
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin = %d: %s", rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode stepup begin: %v", err)
		}
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: ownerKey.assert(t, out.Challenge, rp),
		}
	}

	// 1. Owner creates a Site.
	createRec := doJSON(http.MethodPost, "/api/v1/clients/"+company.ID+"/sites", ownerCookie, ownerCSRF, map[string]any{"name": "Auckland HQ"})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create site = %d: %s", createRec.Code, createRec.Body.String())
	}
	var site ClientSite
	if err := json.Unmarshal(createRec.Body.Bytes(), &site); err != nil {
		t.Fatalf("decode site: %v", err)
	}

	// 2. Owner renames the Site.
	renRec := doJSON(http.MethodPatch, "/api/v1/clients/"+company.ID+"/sites/"+site.ID, ownerCookie, ownerCSRF, map[string]any{"name": "Auckland Main"})
	if renRec.Code != http.StatusOK {
		t.Fatalf("rename site = %d: %s", renRec.Code, renRec.Body.String())
	}

	// 3. Viewer is refused on create, rename, and delete.
	if rec := doJSON(http.MethodPost, "/api/v1/clients/"+company.ID+"/sites", viewerCookie, viewerCSRF, map[string]any{"name": "Viewer Site"}); rec.Code != http.StatusForbidden {
		t.Errorf("viewer create site = %d, want 403", rec.Code)
	}
	if rec := doJSON(http.MethodPatch, "/api/v1/clients/"+company.ID+"/sites/"+site.ID, viewerCookie, viewerCSRF, map[string]any{"name": "Hijack"}); rec.Code != http.StatusForbidden {
		t.Errorf("viewer rename site = %d, want 403", rec.Code)
	}
	if rec := doJSON(http.MethodDelete, "/api/v1/clients/"+company.ID+"/sites/"+site.ID, viewerCookie, viewerCSRF, map[string]any{}); rec.Code != http.StatusForbidden {
		t.Errorf("viewer delete site = %d, want 403", rec.Code)
	}

	// 4. Owner delete WITHOUT passkey step-up MUST be refused (403 step_up_required).
	noStepUpRec := doJSON(http.MethodDelete, "/api/v1/clients/"+company.ID+"/sites/"+site.ID, ownerCookie, ownerCSRF, map[string]any{})
	if noStepUpRec.Code != http.StatusForbidden {
		t.Fatalf("delete site without step-up = %d, want 403", noStepUpRec.Code)
	}
	var suErr map[string]any
	_ = json.Unmarshal(noStepUpRec.Body.Bytes(), &suErr)
	if suErr["error"] != "step_up_required" || suErr["action_type"] != StepUpActionSiteDelete {
		t.Fatalf("expected step_up_required for site.delete, got %v", suErr)
	}

	// 5. Assign a device to the site -> delete WITH passkey step-up MUST be refused (409 Conflict).
	if err := store.UpsertDevice(ctx, Device{ID: "dev-site-1", TenantID: company.ID, SiteID: site.ID, Hostname: "pc-1", Status: "active", LastSeen: now}); err != nil {
		t.Fatalf("UpsertDevice: %v", err)
	}
	nonEmptyRec := doJSON(http.MethodDelete, "/api/v1/clients/"+company.ID+"/sites/"+site.ID, ownerCookie, ownerCSRF, map[string]any{
		"stepup": mintSiteDeleteStepUp(site.ID),
	})
	if nonEmptyRec.Code != http.StatusConflict {
		t.Fatalf("delete non-empty site = %d (body=%s), want 409", nonEmptyRec.Code, nonEmptyRec.Body.String())
	}

	// 6. Create an empty site and delete WITH passkey step-up -> 200 OK.
	emptyCreateRec := doJSON(http.MethodPost, "/api/v1/clients/"+company.ID+"/sites", ownerCookie, ownerCSRF, map[string]any{"name": "Temp Office"})
	if emptyCreateRec.Code != http.StatusCreated {
		t.Fatalf("create empty site = %d", emptyCreateRec.Code)
	}
	var emptySite ClientSite
	_ = json.Unmarshal(emptyCreateRec.Body.Bytes(), &emptySite)

	delRec := doJSON(http.MethodDelete, "/api/v1/clients/"+company.ID+"/sites/"+emptySite.ID, ownerCookie, ownerCSRF, map[string]any{
		"stepup": mintSiteDeleteStepUp(emptySite.ID),
	})
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete empty site with step-up = %d: %s", delRec.Code, delRec.Body.String())
	}
}

func TestPgDeviceEnrollmentDefaultSiteAndNotNullConstraint(t *testing.T) {
	s := newPg(t)
	bg := context.Background()
	msp := asMSP(bg)
	now := time.Now().UTC()

	company, err := s.CreateClient(msp, Client{Name: "PG Default Site Co", Country: "NZ", IsSelf: true, DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	branchSite, err := s.CreateClientSite(asClient(bg, company.ID), company.ID, "Christchurch Office")
	if err != nil {
		t.Fatalf("CreateClientSite branch: %v", err)
	}

	// 1. Direct INSERT with NULL site_id on an active device MUST be rejected by devices_site_id_not_null.
	badDevID, _ := newUUIDv4()
	if err := s.DB.InTenants(bg, []string{company.ID}, false, func(tx pgx.Tx) error {
		_, execErr := tx.Exec(bg, `INSERT INTO devices (id, tenant_id, hostname, status) VALUES ($1::uuid, $2::uuid, 'NULL-SITE-PC', 'active')`, badDevID, company.ID)
		return execErr
	}); err == nil {
		t.Fatal("expected devices_site_id_not_null to reject NULL site_id on new active device")
	}

	// 2. Enroll via Enroller with token without site_id -> attaches automatically to Default Site.
	ca, err := serverenroll.NewCA("PG Test CA", now)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	enroller := &serverenroll.Enroller{CA: ca, Store: s, Now: func() time.Time { return now }}
	plainDefault, _, err := s.CreateToken(asClient(bg, company.ID), company.ID, "Default token", 5, 24*time.Hour, false)
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	res1, err := enroller.Enroll(bg, serverenroll.Request{
		Token:    plainDefault,
		CSRPEM:   makeTestDeviceCSRPEM(t, "pg-laptop-1"),
		Hostname: "pg-laptop-1",
	})
	if err != nil {
		t.Fatalf("Enroll default: %v", err)
	}
	dev1, err := s.GetDevice(asClient(bg, company.ID), company.ID, res1.DeviceID)
	if err != nil {
		t.Fatalf("GetDevice 1: %v", err)
	}
	if dev1.SiteID == "" || dev1.SiteName != DefaultSiteName {
		t.Fatalf("device 1 site = (%q, %q), want non-empty %q", dev1.SiteID, dev1.SiteName, DefaultSiteName)
	}

	// 3. Enroll via Enroller with token naming Christchurch Office -> attaches to Christchurch Office.
	plainBranch, _, err := s.CreateTokenWithSite(asClient(bg, company.ID), company.ID, "Branch token", branchSite.ID, 5, 24*time.Hour, false)
	if err != nil {
		t.Fatalf("CreateTokenWithSite: %v", err)
	}
	res2, err := enroller.Enroll(bg, serverenroll.Request{
		Token:    plainBranch,
		CSRPEM:   makeTestDeviceCSRPEM(t, "pg-laptop-2"),
		Hostname: "pg-laptop-2",
	})
	if err != nil {
		t.Fatalf("Enroll branch: %v", err)
	}
	dev2, err := s.GetDevice(asClient(bg, company.ID), company.ID, res2.DeviceID)
	if err != nil {
		t.Fatalf("GetDevice 2: %v", err)
	}
	if dev2.SiteID != branchSite.ID || dev2.SiteName != "Christchurch Office" {
		t.Fatalf("device 2 site = (%q, %q), want (%q, %q)", dev2.SiteID, dev2.SiteName, branchSite.ID, "Christchurch Office")
	}
}
