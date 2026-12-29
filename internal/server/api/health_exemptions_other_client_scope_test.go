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

// TestHealthExemptionsOtherClientScope403 verifies that a client scoped admin
// of Client A receives HTTP 403 or 404 on the health exemption routes of Client
// B (GET list, POST create, DELETE revoke), while GET on Client A returns 200.
//
// Routes:
//
//	GET    /api/v1/clients/{clientID}/health/exemptions  (router.go:831)
//	POST   /api/v1/clients/{clientID}/health/exemptions  (router.go:833)
//	DELETE /api/v1/clients/{clientID}/health/exemptions/{exemptionID}  (router.go:834)
//
// Each route is mounted behind withSession and withClient
// (RequireClientScope), which rejects a caller whose session is not scoped to
// the requested tenant before the handler runs. A Client A admin is therefore
// rejected for Client B before any store access.
//
// If the withClient gate on any of these routes is removed, the handler runs
// for Client B and returns 200 (or creates/revokes across tenants), which makes
// this test fail. Asserts the status code only, not the message text.
func TestHealthExemptionsOtherClientScope403(t *testing.T) {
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
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Installation owner (MSP scope) creates Client A and Client B.
	ownerKey := newAPITestKey(t, "health-exemptions-other-client-scope-owner")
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

	// Client Admin invited to Client A only. Holds no role on Client B.
	mintSession := func(email, name string) (string, string) {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, auth.RoleClientAdmin, []string{clientA.ID})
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
	aCookie, aCSRF := mintSession("admin-a@clienta.test", "Admin A")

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

	// 1. Client A admin listing Client B's exemptions gets 403 or 404 at the
	//    withClient tenant scope guard: the handler never runs.
	if rec := doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/clients/"+clientB.ID+"/health/exemptions", nil); rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
		t.Fatalf("GET exemptions of other client = %d, want 403 or 404: %s", rec.Code, rec.Body.String())
	}

	// 2. Client A admin creating an exemption on Client B gets 403 or 404. The
	//    cross tenant request is rejected at the tenant scope guard before the
	//    owner-only role check or the step-up check runs.
	if rec := doReq(aCookie, aCSRF, http.MethodPost, "/api/v1/clients/"+clientB.ID+"/health/exemptions", map[string]any{
		"rule_id":      "test-rule",
		"reason":       "A reason that is long enough to pass the minimum length check.",
		"expires_days": 7,
	}); rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
		t.Fatalf("POST exemptions of other client = %d, want 403 or 404: %s", rec.Code, rec.Body.String())
	}

	// 3. Client A admin revoking an exemption on Client B gets 403 or 404 at
	//    the tenant scope guard before the store is touched.
	if rec := doReq(aCookie, aCSRF, http.MethodDelete, "/api/v1/clients/"+clientB.ID+"/health/exemptions/00000000-0000-0000-0000-000000000000", nil); rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
		t.Fatalf("DELETE exemptions of other client = %d, want 403 or 404: %s", rec.Code, rec.Body.String())
	}

	// 4. Same admin listing Client A's own exemptions gets 200. This contrast
	//    proves the session and Client A work, so the 403/404s above come from
	//    the tenant scope check, not from a broken session or a missing route.
	rec := doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/health/exemptions", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET own client exemptions = %d, want 200: %s", rec.Code, rec.Body.String())
	}
}
