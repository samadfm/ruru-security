// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestCSRFDeleteWithoutHeaderReturns403 proves that an authenticated DELETE
// request that omits the X-Ruru-CSRF header is refused with HTTP 403.
//
// DELETE /api/v1/auth/sessions/{sessionID} is a state-changing, authenticated
// route (router.go:672). The without-header call must return 403 even though
// the session is valid; the positive control with a valid per-session CSRF
// token returns 200, proving the route itself works and the 403 is caused by
// the missing CSRF header. If the CSRF verification middleware is removed, the
// without-header call reaches the handler, RevokeSession succeeds and returns
// 200, so this test fails.
func TestCSRFDeleteWithoutHeaderReturns403(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore, Now: clock})
	if err != nil {
		t.Fatalf("auth.NewService: %v", err)
	}
	store := NewMemStore()
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           store,
		Auth:            authSvc,
		Now:             clock,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ownerKey := newAPITestKey(t, "csrf-delete-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	ownerCk, ownerSess, _ := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	deleteReq := func(csrf string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodDelete, "/api/v1/auth/sessions/"+ownerSess.ID, bytes.NewReader([]byte("{}")))
		req.AddCookie(auth.BuildSessionCookie(ownerCk))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		if csrf != "" {
			req.Header.Set(auth.CSRFHeaderName, csrf)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Without the CSRF header the authenticated DELETE is refused with 403.
	if rec := deleteReq(""); rec.Code != http.StatusForbidden {
		t.Fatalf("DELETE without CSRF header = %d, want 403 (body=%s)", rec.Code, rec.Body.String())
	}

	// Positive control: with a valid per-session CSRF token the same DELETE
	// succeeds, proving the route works and the 403 is caused by the CSRF check.
	if rec := deleteReq(ownerCSRF); rec.Code != http.StatusOK {
		t.Fatalf("DELETE with valid CSRF = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
}
