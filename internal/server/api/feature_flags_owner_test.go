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

// TestFeatureFlagsOwnerOnly verifies that GET and PUT /api/v1/settings/feature-flags
// are installation-owner only: a viewer and a client admin receive HTTP 403 on both
// endpoints, while the owner can read the flags (GET 200).
//
// Both routes are mounted in router.go (router.go:809-810) behind withSession and
// withMSP (auth.RequireMSPScope), so a non-MSP-scoped admin is rejected at the route
// guard before either handler runs. PUT additionally requires RoleOwner inside
// handleSetFeatureFlag (router.go:4622).
//
// The test fails if the withMSP guard or the RoleOwner check in handleSetFeatureFlag
// is removed: without them a viewer or client admin reaches the store and the
// endpoint returns 200 instead of 403. The owner GET contrast (200) proves the route
// and session work and the block comes from the scope or role check, not from a broken
// session or a missing route.
//
// Only status codes are asserted, never message text.
func TestFeatureFlagsOwnerOnly(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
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
		t.Fatal(err)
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
		t.Fatal(err)
	}
	h := srv.Handler()

	// Installation owner (MSP scope).
	ownerKey := newAPITestKey(t, "feature-flags-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234",
		ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}

	featureClient, err := memStore.CreateClient(ctx, Client{Name: "Feature Flag Client Ltd", Country: "NZ"})
	if err != nil {
		t.Fatal(err)
	}

	// Mint an installation session for a client-scoped admin: viewer or client
	// admin. Neither holds MSP scope, so withMSP rejects both.
	mintSession := func(email string, role auth.Role) (string, string, *auth.Admin) {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, role, []string{featureClient.ID})
		if err != nil {
			t.Fatalf("CreateInvite(%s): %v", email, err)
		}
		key := newAPITestKey(t, "key-"+email)
		rID, rCh, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4210")
		if err != nil {
			t.Fatalf("BeginInviteAcceptance(%s): %v", email, err)
		}
		adm, err := authSvc.AcceptInvite(ctx, rID, tok, email, "ViewerStrongPass!9876",
			key.register(t, base64.RawURLEncoding.EncodeToString(rCh), rp))
		if err != nil {
			t.Fatalf("AcceptInvite(%s): %v", email, err)
		}
		ck, sess, err := authSvc.RotateSession(ctx, adm.ID, "", "", "127.0.0.1:4210", false)
		if err != nil {
			t.Fatalf("RotateSession(%s): %v", email, err)
		}
		return ck, auth.CSRFTokenForSession(sess), adm
	}

	vCookie, vCSRF, viewer := mintSession("viewer@clienta.test", auth.RoleViewer)
	cCookie, cCSRF, clientAdmin := mintSession("client-admin@clienta.test", auth.RoleClientAdmin)

	ownerCookie, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	// Sanity: the test users really are not MSP scoped so the 403s are meaningful.
	if viewer.IsMSPAdmin() || clientAdmin.IsMSPAdmin() {
		t.Fatal("test user unexpectedly holds MSP admin scope")
	}

	putBody := map[string]any{"flag": "vault", "enabled": true}

	doReq := func(cookie, csrf string, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatalf("encode body: %v", err)
			}
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(auth.BuildSessionCookie(cookie))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		if csrf != "" {
			req.Header.Set(auth.CSRFHeaderName, csrf)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// GET: viewer and client admin are rejected at the withMSP guard: 403.
	for _, tc := range []struct {
		name   string
		cookie string
		csrf   string
	}{
		{name: "viewer", cookie: vCookie, csrf: vCSRF},
		{name: "client admin", cookie: cCookie, csrf: cCSRF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := doReq(tc.cookie, tc.csrf, http.MethodGet, "/api/v1/settings/feature-flags", nil)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("GET %s /api/v1/settings/feature-flags = %d, want 403: %s", tc.name, rec.Code, rec.Body.String())
			}
		})
	}

	// Contrast: installation owner may read the feature flags: 200.
	rec := doReq(ownerCookie, ownerCSRF, http.MethodGet, "/api/v1/settings/feature-flags", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("owner GET /api/v1/settings/feature-flags = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	// PUT: viewer and client admin are rejected: 403.
	for _, tc := range []struct {
		name   string
		cookie string
		csrf   string
	}{
		{name: "viewer", cookie: vCookie, csrf: vCSRF},
		{name: "client admin", cookie: cCookie, csrf: cCSRF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := doReq(tc.cookie, tc.csrf, http.MethodPut, "/api/v1/settings/feature-flags", putBody)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("PUT %s /api/v1/settings/feature-flags = %d, want 403: %s", tc.name, rec.Code, rec.Body.String())
			}
		})
	}
}
