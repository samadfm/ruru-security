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

// TestClientScopedAdminGets403Or404OnOtherClientTokens verifies that a
// client-scoped admin of Client A receives HTTP 403 or 404 for the enrolment
// token routes of Client B.
//
// Routes:
//
//	GET /api/v1/clients/{clientID}/tokens  (handleListTokens,  router.go:896)
//	POST /api/v1/clients/{clientID}/tokens  (handleCreateToken, router.go:922)
//	POST /api/v1/clients/{clientID}/tokens/{tokenID}/revoke  (handleRevokeToken, router.go:923)
//
// All three are mounted behind withSession and withClient
// (RequireClientScope), which rejects a caller whose session is not scoped to
// the path tenant before the handler or the store runs.
//
// Client B's admin saves a token in Client B first, so that a cross-tenant
// read or revoke that reached the store would succeed (HTTP 200) instead of
// being rejected; that proves the rejection comes from the tenant scope
// guard, not from a missing token. Client A's admin then lists Client B's
// tokens, creates a token in Client B and revokes Client B's token: each is
// rejected at withClient before the store runs (HTTP 403). If the withClient
// guard on any of these routes is removed, the mem store accepts the request
// and returns HTTP 200, which fails this test.
//
// Client A's admin listing its own tokens returns HTTP 200, a positive
// control that proves the session and the route work. Client B's admin
// revoking its own token returns HTTP 200, proving Client B's session and the
// revoke route work.
//
// Asserts the status code only, not the message text.
func TestClientScopedAdminGets403Or404OnOtherClientTokens(t *testing.T) {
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
		t.Fatal(err)
	}

	memStore := NewMemStore()
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           memStore,
		Auth:            authSvc,
		Now:             clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Installation owner (MSP scope) creates Client A and Client B.
	ownerKey := newAPITestKey(t, "tokens-other-client-scope-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234",
		ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	clientA, err := memStore.CreateClient(ctx, Client{Name: "Client A", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}
	clientB, err := memStore.CreateClient(ctx, Client{Name: "Client B", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}

	// Mint a client scoped admin session for the given client.
	mintClientAdmin := func(email, name, clientID string) (string, string) {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, auth.RoleClientAdmin, []string{clientID})
		if err != nil {
			t.Fatalf("CreateInvite(%s): %v", email, err)
		}
		key := newAPITestKey(t, "key-"+email)
		rID, rCh, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4210")
		if err != nil {
			t.Fatalf("BeginInviteAcceptance(%s): %v", email, err)
		}
		adm, err := authSvc.AcceptInvite(ctx, rID, tok, name, "AdminStrongPass!9876",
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
	adminA, adminACsrf := mintClientAdmin("admin-a@clienta.test", "Admin A", clientA.ID)
	adminB, adminBCsrf := mintClientAdmin("admin-b@clientb.test", "Admin B", clientB.ID)

	// Seed one enrolment token in Client B with the store helper used by the
	// create route. No production code is changed by this test-only file.
	_, tokB, err := memStore.CreateToken(ctx, clientB.ID, "Client B enrolment token", 1, 24*time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}

	tokenBody := map[string]any{
		"label":            "Client B enrolment token",
		"max_uses":         1,
		"ttl_hours":        24,
		"require_approval": false,
	}

	doReq := func(ck, csrf string, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatalf("encode body: %v", err)
			}
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(auth.BuildSessionCookie(ck))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, csrf)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Positive control: Client A admin lists its own tokens: HTTP 200. Proves
	// the session and the token list route work.
	listOwn := doReq(adminA, adminACsrf, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/tokens", nil)
	if listOwn.Code != http.StatusOK {
		t.Fatalf("GET own tokens = %d, want 200: %s", listOwn.Code, listOwn.Body.String())
	}

	// Positive control: Client B admin revokes its own token: HTTP 200. Proves
	// Client B's session, the seeded token and the revoke route work.
	revokeOwn := doReq(adminB, adminBCsrf, http.MethodPost,
		"/api/v1/clients/"+clientB.ID+"/tokens/"+tokB.ID+"/revoke", nil)
	if revokeOwn.Code != http.StatusOK {
		t.Fatalf("POST revoke own token = %d, want 200: %s", revokeOwn.Code, revokeOwn.Body.String())
	}

	// Client A admin lists Client B's enrolment tokens: withClient rejects at
	// the tenant scope guard before handleListTokens runs (HTTP 403). If the
	// guard is removed, ListTokens(clientB) returns Client B's seeded token
	// and the route returns HTTP 200, which fails this test. Assert the
	// status code only, not the message text.
	listB := doReq(adminA, adminACsrf, http.MethodGet, "/api/v1/clients/"+clientB.ID+"/tokens", nil)
	if listB.Code != http.StatusForbidden && listB.Code != http.StatusNotFound {
		t.Fatalf("GET tokens of other client = %d, want 403 or 404", listB.Code)
	}

	// Client A admin creates an enrolment token in Client B: withClient
	// rejects at the tenant scope guard before requireWriteRole and step-up
	// run (HTTP 403).
	createB := doReq(adminA, adminACsrf, http.MethodPost,
		"/api/v1/clients/"+clientB.ID+"/tokens", tokenBody)
	if createB.Code != http.StatusForbidden && createB.Code != http.StatusNotFound {
		t.Fatalf("POST tokens in other client = %d, want 403 or 404", createB.Code)
	}

	// Client A admin revokes Client B's seeded token: withClient rejects at
	// the tenant scope guard before RevokeToken runs (HTTP 403). If the guard
	// is removed, RevokeToken(clientB, tokB.ID) finds Client B's token and
	// revokes it (HTTP 200), which fails this test.
	revokeB := doReq(adminA, adminACsrf, http.MethodPost,
		"/api/v1/clients/"+clientB.ID+"/tokens/"+tokB.ID+"/revoke", nil)
	if revokeB.Code != http.StatusForbidden && revokeB.Code != http.StatusNotFound {
		t.Fatalf("POST revoke token of other client = %d, want 403 or 404", revokeB.Code)
	}
}
