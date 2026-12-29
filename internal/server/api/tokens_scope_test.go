// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestTokensOtherClientListAndViewerCreate403 verifies that enrolment token
// list and create at /api/v1/clients/{clientID}/tokens are scoped to the
// caller's client.
//
// GET returns 403 for an admin scoped to another client: the withClient
// tenant-scope guard on the route rejects before the store is touched.
// POST returns 403 for a viewer: requireWriteRole in handleCreateToken
// rejects non-write roles before step-up or store access.
//
// The test fails if the withClient guard on GET /tokens or the
// requireWriteRole check in handleCreateToken is removed or bypassed, because
// the mem store would then list or create tokens for any client and return 2xx.
func TestTokensOtherClientListAndViewerCreate403(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{
		RP:              rp,
		Store:           authStore,
		Now:             func() time.Time { return now },
		BreachedChecker: auth.NewDefaultBreachedChecker(),
	})
	if err != nil {
		t.Fatal(err)
	}

	memStore := NewMemStore()
	srv, err := NewServer(Dependencies{
		Store:           memStore,
		Auth:            authSvc,
		Now:             func() time.Time { return now },
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Installation owner (MSP scope) creates Client A and Client B.
	ownerKey := newAPITestKey(t, "token-scope-owner")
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

	// Mint a client scoped admin session for the given client and role.
	mintSession := func(email, name, clientID string, role auth.Role) (string, string) {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, role, []string{clientID})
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

	aCookie, aCSRF := mintSession("admin-a@clienta.test", "Admin A", clientA.ID, auth.RoleClientAdmin)
	viewerCookie, viewerCSRF := mintSession("viewer-a@clienta.test", "Viewer A", clientA.ID, auth.RoleViewer)

	// doReq issues an authenticated, CSRF-tagged request through the full
	// router so the withClient and requireWriteRole guards are exercised.
	doReq := func(cookie, csrf string, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, jsonBody(body))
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

	// Positive control: an admin of Client A can list their own tokens.
	own := doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/tokens", nil)
	if own.Code != http.StatusOK {
		t.Fatalf("GET own tokens: expected 200, got %d: %s", own.Code, own.Body.String())
	}

	// A client admin of Client A listing Client B's enrolment tokens is
	// rejected at the withClient tenant scope guard: 403, no store access.
	other := doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/clients/"+clientB.ID+"/tokens", nil)
	if other.Code != http.StatusForbidden {
		t.Fatalf("GET tokens of other client = %d, want 403: %s", other.Code, other.Body.String())
	}

	// A viewer on Client A creating an enrolment token is rejected by
	// requireWriteRole: 403 "write permission required", before step-up.
	create := doReq(viewerCookie, viewerCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/tokens", map[string]any{
		"label":            "Viewer token",
		"max_uses":         1,
		"ttl_hours":        24,
		"require_approval": false,
	})
	if !roleForbidden(create) {
		t.Fatalf("POST tokens as viewer = %d, want 403 write permission required: %s", create.Code, create.Body.String())
	}
}
