// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestStepUpBeginAndVerifyRejectUnauthenticated verifies that unauthenticated
// callers receive 401 on the passkey step-up begin and verify routes. Both
// routes are mounted behind withSession (RequireSessionWithOrigins) at
// router.go:667-668, so the session middleware rejects a missing session
// cookie before either handler runs.
//
// The test fails if the withSession middleware is removed from either route:
// an unauthenticated call would then reach the handler (or a different
// status) instead of 401. No role, scope or tenant check is loosened.
//
// Routes covered:
//   - POST /api/v1/auth/stepup/begin  (handleStepUpBeginV2)
//   - POST /api/v1/auth/stepup/verify (handleStepUpVerify)
func TestStepUpBeginAndVerifyRejectUnauthenticated(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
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
	srv, err := NewServer(Dependencies{
		Store:           memStore,
		Auth:            authSvc,
		Now:             clock,
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	h := srv.Handler()

	// A valid owner session, used to prove the session middleware lets
	// authenticated requests through: they must not be rejected with 401.
	rawToken := "stepup-viewer-session-token-001"
	tokenHash := sha256.Sum256([]byte(rawToken))
	owner := &auth.Admin{
		ID:             "admin-stepup-viewer",
		Email:          "owner-stepup-viewer@example.test",
		DisplayName:    "Owner",
		Role:           auth.RoleOwner,
		SessionVersion: 1,
		Disabled:       false,
	}
	if err := authStore.CreateOwner(ctx, owner); err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	sess := &auth.Session{
		ID:             "session-stepup-viewer",
		TokenHash:      tokenHash[:],
		AdminID:        owner.ID,
		SessionVersion: 1,
		CSRFSecret:     make([]byte, 32),
		CreatedAt:      now,
		LastSeenAt:     now,
		ExpiresAt:      now.Add(time.Hour),
		Revoked:        false,
	}
	if err := authStore.CreateSession(ctx, sess, 1); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	authedHeaders := func(req *http.Request) {
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	}

	routes := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/v1/auth/stepup/begin"},
		{http.MethodPost, "/api/v1/auth/stepup/verify"},
	}

	t.Run("unauthenticated callers get 401", func(t *testing.T) {
		for _, rt := range routes {
			req := httptest.NewRequest(rt.method, rt.path, nil)
			authedHeaders(req)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s %s without session = %d, want 401: %s", rt.method, rt.path, rec.Code, rec.Body.String())
			}
		}
	})

	t.Run("authenticated callers are not rejected with 401 by the session middleware", func(t *testing.T) {
		for _, rt := range routes {
			req := httptest.NewRequest(rt.method, rt.path, nil)
			authedHeaders(req)
			req.AddCookie(auth.BuildSessionCookie(rawToken))
			// No CSRF token: the session middleware must pass, so the response
			// is a later gate (CSRF 403 or handler 400), never 401.
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code == http.StatusUnauthorized {
				t.Errorf("%s %s with valid session = 401, want not-401: %s", rt.method, rt.path, rec.Body.String())
			}
		}
	})
}
