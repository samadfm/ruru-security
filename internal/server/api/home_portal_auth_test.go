// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestHomePortalRequiresHomeSessionAndCSRF proves every /api/v1/home/portal
// route rejects a missing Home session cookie (401), and that every mutating
// (POST) portal route rejects a valid session without the CSRF token (403).
// It runs against the in-memory store with no database.
func TestHomePortalRequiresHomeSessionAndCSRF(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore, Now: clock})
	if err != nil {
		t.Fatalf("auth.NewService: %v", err)
	}
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		InstallMode:     InstallModeProvider,
		Store:           NewMemStore(),
		Auth:            authSvc,
		Now:             clock,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	token, hash, err := auth.RandomTokenAndHash(32)
	if err != nil {
		t.Fatalf("auth.RandomTokenAndHash: %v", err)
	}
	csrfSecret := make([]byte, 32)
	if _, err := rand.Read(csrfSecret); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	sess := auth.HomeCustomerSession{
		ID:         "home-portal-session-1",
		TenantID:   "home-tenant-1",
		TokenHash:  hash,
		CSRFSecret: csrfSecret,
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  now.Add(time.Hour),
	}
	if err := authStore.CreateHomeCustomerSession(ctx, &sess); err != nil {
		t.Fatalf("CreateHomeCustomerSession: %v", err)
	}
	homeCSRF := auth.CSRFTokenForHomeCustomerSession(&sess)

	portalRoutes := []struct {
		method   string
		path     string
		mutating bool
	}{
		{http.MethodGet, "/api/v1/home/portal/customer", false},
		{http.MethodGet, "/api/v1/home/portal/devices", false},
		{http.MethodPost, "/api/v1/home/portal/stepup/begin", true},
		{http.MethodPost, "/api/v1/home/portal/devices/device-1/update-windows", true},
		{http.MethodPost, "/api/v1/home/portal/devices/device-1/remove-app", true},
	}

	h := srv.Handler()
	baseHeaders := func(req *http.Request) {
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	}

	t.Run("no session cookie is 401", func(t *testing.T) {
		for _, route := range portalRoutes {
			req := httptest.NewRequest(route.method, route.path, nil)
			baseHeaders(req)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s %s without session = %d, want 401: %s", route.method, route.path, rec.Code, rec.Body.String())
			}
		}
	})

	t.Run("valid session without CSRF token on POST is 403", func(t *testing.T) {
		for _, route := range portalRoutes {
			if !route.mutating {
				continue
			}
			req := httptest.NewRequest(route.method, route.path, nil)
			baseHeaders(req)
			req.AddCookie(&http.Cookie{Name: auth.HomeSessionCookieName, Value: token})
			// deliberately no X-Ruru-CSRF header
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Errorf("%s %s with session but no CSRF = %d, want 403: %s", route.method, route.path, rec.Code, rec.Body.String())
			}
		}
	})

	t.Run("valid session with CSRF token is not rejected by auth", func(t *testing.T) {
		for _, route := range portalRoutes {
			req := httptest.NewRequest(route.method, route.path, nil)
			baseHeaders(req)
			req.AddCookie(&http.Cookie{Name: auth.HomeSessionCookieName, Value: token})
			req.Header.Set(auth.CSRFHeaderName, homeCSRF)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code == http.StatusUnauthorized || rec.Code == http.StatusForbidden {
				t.Errorf("%s %s with valid session and CSRF = %d, want not 401/403: %s", route.method, route.path, rec.Code, rec.Body.String())
			}
		}
	})
}
