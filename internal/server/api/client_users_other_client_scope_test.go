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

// TestClientUsersOtherClientScope403 verifies that a client-scoped admin of
// Client A receives HTTP 403 or 404 for the client users routes of Client B,
// while their own client's user list returns 200.
//
// Routes:
//
//	GET /api/v1/clients/{clientID}/users        (handleListClientUsers, router.go:820)
//	POST /api/v1/clients/{clientID}/users       (handleCreateClientUser, router.go:821)
//
// Both are mounted behind withSession and withClient (RequireClientScope),
// which rejects a caller whose session does not include the path tenant before
// the handler runs. A Client A admin is therefore rejected for Client B before
// any store access.
//
// If the withClient gate on either route is removed, the handler runs for
// Client B and returns 2xx, which makes this test fail. Asserts the status code
// only, not the message text.
func TestClientUsersOtherClientScope403(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 13, 0, 0, 0, time.UTC)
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

	// Owner (MSP scope) creates Client A and Client B.
	ownerKey := newAPITestKey(t, "client-users-other-client-scope-owner")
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

	// Client admin invited to Client A only. Holds no role on Client B.
	mintClientAdmin := func(email, name, clientID string) (*apiTestKey, string, string) {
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
		return key, ck, auth.CSRFTokenForSession(sess)
	}
	adminAKey, adminA, adminACsrf := mintClientAdmin("admin-a@clienta.test", "Admin A", clientA.ID)

	doReq := func(ck, csrf string, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(auth.BuildSessionCookie(ck))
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

	mintStepUp := func(action string, payload any, key *apiTestKey, ck, csrf string) *auth.ActionStepUpProof {
		t.Helper()
		rec := doReq(ck, csrf, http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": action,
			"payload":     payload,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin(%s): %d %s", action, rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: key.assert(t, out.Challenge, rp),
		}
	}

	// Positive control: Client A admin reading their own client's users gets
	// 200. This proves the session and the route work, so any rejection of
	// Client B comes from the tenant scope check.
	rec := doReq(adminA, adminACsrf, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/users", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET own client users = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	// Client B targets: the Client A admin must receive 403 or 404 for Client B's
	// client users. The withClient gate rejects before the handler runs.
	// Assert the status code only, not the message text.
	createProof := mintStepUp(StepUpActionTeamInvite, map[string]any{
		"email":          "newuser@clientb.test",
		"role":           "viewer",
		"tenant_ids":     []string{clientB.ID},
		"console_access": true,
	}, adminAKey, adminA, adminACsrf)
	crossTenant := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/clients/" + clientB.ID + "/users", nil},
		{http.MethodPost, "/api/v1/clients/" + clientB.ID + "/users", map[string]any{
			"email":          "newuser@clientb.test",
			"display_name":   "New User",
			"role":           "viewer",
			"console_access": true,
			"password":       "UniqueClientPass!2026#B",
			"stepup":         createProof,
		}},
	}
	for _, c := range crossTenant {
		rec := doReq(adminA, adminACsrf, c.method, c.path, c.body)
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
			t.Fatalf("%s %s: expected 403 or 404, got %d", c.method, c.path, rec.Code)
		}
	}
}
