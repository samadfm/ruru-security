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

// TestClientScopedAdminGets403Or404OnOtherClientPolicies verifies that a
// client-scoped admin of Client A receives HTTP 403 or 404 when reading the
// policy of Client B through GET /api/v1/clients/{clientID}/policies.
//
// Route: GET /api/v1/clients/{clientID}/policies (handleGetPolicy, router.go:955),
// mounted behind withSession and withClient (RequireClientScope), which rejects
// a caller whose session is not scoped to the path tenant before the handler or
// the store runs.
//
// Client B's own admin saves Client B's policy first, so the route works and so
// that, if the withClient guard on the route is removed, handleGetPolicy reaches
// Store.GetPolicy(clientB), finds Client B's saved policy and returns HTTP 200,
// which fails this test. Client A's admin then reads Client B's policy:
// withClient rejects at the tenant scope guard (HTTP 403), the store is never
// touched.
//
// Client A's admin reading its own policy returns HTTP 200, a positive control
// that proves the session and the route work and that the rejection comes from
// the tenant scope check, not from a missing policy or a broken session.
//
// Asserts the status code only, not the message text.
func TestClientScopedAdminGets403Or404OnOtherClientPolicies(t *testing.T) {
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
	ownerKey := newAPITestKey(t, "policies-other-client-scope-owner")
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

	policyBody := func(name string) map[string]any {
		return map[string]any{
			"name":     name,
			"template": "recommended",
			"modules": map[string]bool{
				"defender":      true,
				"firewall":      true,
				"web_filtering": true,
			},
		}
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

	// Client B admin saves Client B's policy: the route works for its own
	// tenant, and Client B's policy is stored so that a cross-tenant read that
	// reached the store would find it (HTTP 200) instead of not found.
	saveB := doReq(adminB, adminBCsrf, http.MethodPut, "/api/v1/clients/"+clientB.ID+"/policies", policyBody("Client B Workstation"))
	if saveB.Code != http.StatusOK {
		t.Fatalf("PUT Client B own policy = %d, want 200: %s", saveB.Code, saveB.Body.String())
	}

	// Client A admin saves its own policy.
	saveA := doReq(adminA, adminACsrf, http.MethodPut, "/api/v1/clients/"+clientA.ID+"/policies", policyBody("Client A Workstation"))
	if saveA.Code != http.StatusOK {
		t.Fatalf("PUT Client A own policy = %d, want 200: %s", saveA.Code, saveA.Body.String())
	}

	// Positive control: Client A admin reads its own policy: HTTP 200. Proves
	// the session and the route work.
	getA := doReq(adminA, adminACsrf, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/policies", nil)
	if getA.Code != http.StatusOK {
		t.Fatalf("GET own client policy = %d, want 200: %s", getA.Code, getA.Body.String())
	}

	// Client A admin reads Client B's policy: withClient rejects before
	// handleGetPolicy runs (HTTP 403). If the withClient guard on the route is
	// removed, GetPolicy(clientB) finds Client B's saved policy and returns
	// HTTP 200, which fails this test. Assert the status code only, not the
	// message text.
	getB := doReq(adminA, adminACsrf, http.MethodGet, "/api/v1/clients/"+clientB.ID+"/policies", nil)
	if getB.Code != http.StatusForbidden && getB.Code != http.StatusNotFound {
		t.Fatalf("GET policy of other client = %d, want 403 or 404", getB.Code)
	}
}
