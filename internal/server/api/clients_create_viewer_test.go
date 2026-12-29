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

// TestClientCreateViewer403 verifies that a viewer (read-only role) receives
// HTTP 403 when creating a client via POST /api/v1/clients. The route is
// mounted at router.go:703 behind withSession and withMSP
// (auth.RequireMSPScope), so an installation viewer is rejected at the MSP
// scope check before handleCreateClient is reached. handleCreateClient itself
// performs no role check.
//
// Route: POST /api/v1/clients (withMSP, owner or MSP admin only).
//
// The test fails if the withMSP middleware is removed from the route: without
// it the viewer reaches handleCreateClient, which has no role check, and the
// create returns 201 instead of 403. The owner contrast (201) proves the
// route and session work and the block comes from the MSP scope check, not
// from a broken session or a missing route.
func TestClientCreateViewer403(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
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
		InstallMode:     InstallModeProvider,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Installation owner (MSP scope).
	ownerKey := newAPITestKey(t, "client-create-viewer-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234",
		ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}

	viewerClient, err := memStore.CreateClient(ctx, Client{Name: "ViewerCo Ltd", Country: "NZ"})
	if err != nil {
		t.Fatal(err)
	}

	// Viewer: client-scoped, read-only. Not MSP scope, so withMSP rejects.
	mintViewer := func(email string) (string, string) {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, auth.RoleViewer, []string{viewerClient.ID})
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
		return ck, auth.CSRFTokenForSession(sess)
	}
	vCookie, vCSRF := mintViewer("viewer@clienta.test")

	ownerCookie, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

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
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Viewer creating a client is rejected at the withMSP guard: 403.
	if rec := doReq(vCookie, vCSRF, http.MethodPost, "/api/v1/clients", map[string]any{
		"name": "Viewer Must Not Create",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer POST /api/v1/clients = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Contrast: MSP admin (owner) can create a client: 201. Proves the route
	// works and the viewer 403 comes from the MSP scope check.
	if rec := doReq(ownerCookie, ownerCSRF, http.MethodPost, "/api/v1/clients", map[string]any{
		"name": "Owner Created Client",
	}); rec.Code != http.StatusCreated {
		t.Fatalf("owner POST /api/v1/clients = %d, want 201: %s", rec.Code, rec.Body.String())
	}
}
