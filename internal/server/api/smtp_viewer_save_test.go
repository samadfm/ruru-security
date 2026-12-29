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

// TestSMTPViewerSave403 verifies that a viewer role is rejected with HTTP 403
// on PUT /api/v1/settings/smtp (the SMTP settings save route). The route is
// guarded by withMSP (owner or MSP admin only), so a viewer must be rejected
// before the store is touched. If the withMSP guard is removed from the route,
// this test fails.
func TestSMTPViewerSave403(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 8, 8, 0, 0, 0, time.UTC)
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

	ownerKey := newAPITestKey(t, "smtp-viewer-save-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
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
		key := newAPITestKey(t, "smtp-viewer-save-key-"+email)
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

	// Viewer cannot save SMTP settings: 403.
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
}
