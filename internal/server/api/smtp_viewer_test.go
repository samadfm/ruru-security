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

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestSMTPViewerCannotReadOrChange verifies that a viewer role cannot read
// SMTP settings, change them, or send a test email.
// TestSMTPClientScopedAdminSaveAndTest403 verifies the same for a
// client-scoped admin. All SMTP routes
// are guarded by withMSP (owner or MSP admin only), so neither role may read,
// save, or test SMTP settings. If the withMSP guard is removed from any SMTP
// route, the affected test fails.
func TestSMTPViewerCannotReadOrChange(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 8, 7, 0, 0, 0, time.UTC)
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

	ownerKey := newAPITestKey(t, "smtp-viewer-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCk, ownerSess, _ := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	clientA, err := memStore.CreateClient(ctx, Client{Name: "ViewerCo Ltd", Country: "NZ"})
	if err != nil {
		t.Fatal(err)
	}

	mintAdminSession := func(email string, role auth.Role, tenants []string) (string, string, *auth.Admin) {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, role, tenants)
		if err != nil {
			t.Fatalf("CreateInvite(%s): %v", email, err)
		}
		key := newAPITestKey(t, "smtp-viewer-key-"+email)
		rID, rCh, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4210")
		if err != nil {
			t.Fatalf("BeginInviteAcceptance(%s): %v", email, err)
		}
		adm, err := authSvc.AcceptInvite(ctx, rID, tok, email, "StrongInvitePass!1234", key.register(t, base64.RawURLEncoding.EncodeToString(rCh), rp))
		if err != nil {
			t.Fatalf("AcceptInvite(%s): %v", email, err)
		}
		ck, sess, err := authSvc.RotateSession(ctx, adm.ID, "", "", "127.0.0.1:4210", false)
		if err != nil {
			t.Fatalf("RotateSession(%s): %v", email, err)
		}
		return ck, auth.CSRFTokenForSession(sess), adm
	}

	vCk, vCSRF, _ := mintAdminSession("viewer@ruru.local", auth.RoleViewer, []string{clientA.ID})

	doReqAs := func(ck, csrf, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		if ck != "" {
			req.AddCookie(auth.BuildSessionCookie(ck))
		}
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

	// 1. Viewer cannot read SMTP settings.
	if rec := doReqAs(vCk, vCSRF, http.MethodGet, "/api/v1/settings/smtp", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer GET /api/v1/settings/smtp = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// 2. Viewer cannot read SMTP presets.
	if rec := doReqAs(vCk, vCSRF, http.MethodGet, "/api/v1/settings/smtp/presets", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer GET /api/v1/settings/smtp/presets = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// 3. Viewer cannot change SMTP settings.
	if rec := doReqAs(vCk, vCSRF, http.MethodPut, "/api/v1/settings/smtp", map[string]any{
		"host":         "smtp.example.com",
		"port":         587,
		"tls_mode":     "starttls",
		"username":     "alerts@example.com",
		"password":     "app-pass",
		"from_address": "alerts@example.com",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer PUT /api/v1/settings/smtp = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// 4. Viewer cannot send a test email.
	if rec := doReqAs(vCk, vCSRF, http.MethodPost, "/api/v1/settings/smtp/test", map[string]any{"to": "user@example.com"}); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer POST /api/v1/settings/smtp/test = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// 5. Owner can still read SMTP settings (guard works, not broken for owner).
	if rec := doReqAs(ownerCk, ownerCSRF, http.MethodGet, "/api/v1/settings/smtp", nil); rec.Code != http.StatusOK {
		t.Fatalf("owner GET /api/v1/settings/smtp = %d, want 200: %s", rec.Code, rec.Body.String())
	}
}

// TestSMTPClientScopedAdminSaveAndTest403 verifies that a client-scoped admin
// (client_admin on one tenant) cannot save installation SMTP settings or send
// an SMTP test email. SMTP settings are installation-global and every SMTP
// route is guarded by withMSP (owner or MSP admin only), so a client-scoped
// admin must receive 403 on both routes. If the withMSP guard is removed from
// the save or test route, the client-scoped admin gets past the gate and this
// test fails.
func TestSMTPClientScopedAdminSaveAndTest403(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 8, 7, 30, 0, 0, time.UTC)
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

	ownerKey := newAPITestKey(t, "smtp-client-admin-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCk, ownerSess, _ := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	clientA, err := memStore.CreateClient(ctx, Client{Name: "ClientCo Ltd", Country: "NZ"})
	if err != nil {
		t.Fatal(err)
	}

	mintAdminSession := func(email string, role auth.Role, tenants []string) (string, string, *auth.Admin) {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, role, tenants)
		if err != nil {
			t.Fatalf("CreateInvite(%s): %v", email, err)
		}
		key := newAPITestKey(t, "smtp-client-admin-key-"+email)
		rID, rCh, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4210")
		if err != nil {
			t.Fatalf("BeginInviteAcceptance(%s): %v", email, err)
		}
		adm, err := authSvc.AcceptInvite(ctx, rID, tok, email, "StrongInvitePass!1234", key.register(t, base64.RawURLEncoding.EncodeToString(rCh), rp))
		if err != nil {
			t.Fatalf("AcceptInvite(%s): %v", email, err)
		}
		ck, sess, err := authSvc.RotateSession(ctx, adm.ID, "", "", "127.0.0.1:4210", false)
		if err != nil {
			t.Fatalf("RotateSession(%s): %v", email, err)
		}
		return ck, auth.CSRFTokenForSession(sess), adm
	}

	cCk, cCSRF, _ := mintAdminSession("client-admin@ruru.local", auth.RoleClientAdmin, []string{clientA.ID})

	doReqAs := func(ck, csrf, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		if ck != "" {
			req.AddCookie(auth.BuildSessionCookie(ck))
		}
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

	smtpBody := map[string]any{
		"host":         "smtp.example.com",
		"port":         587,
		"tls_mode":     "starttls",
		"username":     "alerts@example.com",
		"password":     "app-pass",
		"from_address": "alerts@example.com",
	}

	// Client-scoped admin cannot save installation SMTP settings.
	if rec := doReqAs(cCk, cCSRF, http.MethodPut, "/api/v1/settings/smtp", smtpBody); rec.Code != http.StatusForbidden {
		t.Fatalf("client-scoped admin PUT /api/v1/settings/smtp = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Client-scoped admin cannot send an SMTP test email.
	if rec := doReqAs(cCk, cCSRF, http.MethodPost, "/api/v1/settings/smtp/test", map[string]any{"to": "user@example.com"}); rec.Code != http.StatusForbidden {
		t.Fatalf("client-scoped admin POST /api/v1/settings/smtp/test = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Owner can still read SMTP settings: the guard works and is not broken
	// for MSP scope.
	if rec := doReqAs(ownerCk, ownerCSRF, http.MethodGet, "/api/v1/settings/smtp", nil); rec.Code != http.StatusOK {
		t.Fatalf("owner GET /api/v1/settings/smtp = %d, want 200: %s", rec.Code, rec.Body.String())
	}
}
