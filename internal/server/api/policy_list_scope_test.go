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

// TestPolicyListClientANeverContainsClientBPolicies verifies that the policy
// for Client A never contains Client B's policy.
//
// Policies are served by GET /api/v1/clients/{clientID}/policies (router.go:955),
// mounted behind the withClient tenant-scoping middleware. handleGetPolicy
// (router.go:4158) reads the policy through Store.GetPolicy(tenantID), so a
// Client A admin can only see Client A's policy.
//
// The test saves a distinct policy for each client, then has Client A's admin
// read both. Client A's own policy returns 200 with Client A's tenant_id and
// name and never Client B's. Reading Client B's policy returns 403, so Client
// B's policy is never returned to Client A. Client B's admin reading their own
// policy returns 200 as a contrast, proving the session and Client B work and
// the Client A result comes from tenant scoping, not from an empty store.
//
// The test fails if the withClient scope guard on the policy route is removed:
// without it Client A could read Client B's policy (HTTP 200 with Client B's
// tenant_id and name). It also fails if GetPolicy returns the wrong tenant's
// row (Client A's response would carry Client B's tenant_id or name).
func TestPolicyListClientANeverContainsClientBPolicies(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

	memStore := NewMemStore()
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
	ownerKey := newAPITestKey(t, "policy-list-owner")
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

	// Mint a client-scoped admin session for the given client.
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
	aCookie, aCSRF := mintClientAdmin("admin-a@clienta.test", "Admin A", clientA.ID)
	bCookie, bCSRF := mintClientAdmin("admin-b@clientb.test", "Admin B", clientB.ID)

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

	// Each client admin saves their own policy (write role on own tenant).
	saveA := doReq(aCookie, aCSRF, http.MethodPut, "/api/v1/clients/"+clientA.ID+"/policies", policyBody("Client A Workstation"))
	if saveA.Code != http.StatusOK {
		t.Fatalf("PUT Client A own policy = %d, want 200: %s", saveA.Code, saveA.Body.String())
	}
	saveB := doReq(bCookie, bCSRF, http.MethodPut, "/api/v1/clients/"+clientB.ID+"/policies", policyBody("Client B Workstation"))
	if saveB.Code != http.StatusOK {
		t.Fatalf("PUT Client B own policy = %d, want 200: %s", saveB.Code, saveB.Body.String())
	}

	// Client A admin reads its own policy: 200, and it carries Client A's
	// tenant_id and name, never Client B's.
	getA := doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/policies", nil)
	if getA.Code != http.StatusOK {
		t.Fatalf("GET Client A own policy = %d, want 200: %s", getA.Code, getA.Body.String())
	}
	var polA Policy
	if err := json.Unmarshal(getA.Body.Bytes(), &polA); err != nil {
		t.Fatalf("parse Client A policy: %v", err)
	}
	if polA.TenantID != clientA.ID {
		t.Fatalf("Client A policy tenant_id = %q, want %q", polA.TenantID, clientA.ID)
	}
	if polA.Name != "Client A Workstation" {
		t.Fatalf("Client A policy name = %q, want %q", polA.Name, "Client A Workstation")
	}
	if polA.TenantID == clientB.ID || polA.Name == "Client B Workstation" {
		t.Fatalf("Client A policy = %+v, must not contain Client B's policy", polA)
	}

	// Client A admin reads Client B's policy: blocked at the withClient guard
	// (HTTP 403), so Client B's policy is never returned to Client A.
	getB := doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/clients/"+clientB.ID+"/policies", nil)
	if getB.Code != http.StatusForbidden {
		t.Fatalf("GET Client B policy as Client A admin = %d, want 403: %s", getB.Code, getB.Body.String())
	}

	// Contrast: Client B admin reads its own policy: 200 with Client B's data,
	// proving the session and Client B work and the Client A result comes from
	// tenant scoping, not from an empty or broken policy store.
	getBOwn := doReq(bCookie, bCSRF, http.MethodGet, "/api/v1/clients/"+clientB.ID+"/policies", nil)
	if getBOwn.Code != http.StatusOK {
		t.Fatalf("GET Client B own policy = %d, want 200: %s", getBOwn.Code, getBOwn.Body.String())
	}
	var polB Policy
	if err := json.Unmarshal(getBOwn.Body.Bytes(), &polB); err != nil {
		t.Fatalf("parse Client B policy: %v", err)
	}
	if polB.TenantID != clientB.ID {
		t.Fatalf("Client B policy tenant_id = %q, want %q", polB.TenantID, clientB.ID)
	}
	if polB.Name != "Client B Workstation" {
		t.Fatalf("Client B policy name = %q, want %q", polB.Name, "Client B Workstation")
	}
}
