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

// TestPolicyTemplatesOtherClientScope403 verifies that a client-scoped admin
// of Client A cannot read policy templates, which are installation-scoped and
// mounted behind withMSP (RequireMSPScope) at router.go:985 and router.go:987.
//
// A client-scoped admin holds no MSP role, so GET /api/v1/policy-templates and
// GET /api/v1/policy-templates/{templateID} return 403 before the handler runs.
// Client B existing as another client does not change the result: the block
// comes from the MSP scope check, not from tenant row scoping.
//
// The test fails if the withMSP middleware on either read route is removed:
// without it, a client-scoped admin reaches the handler and receives 200
// (list or get) instead of 403. The MSP owner contrast (200 on the same
// routes) proves the routes work and the 403s come from the MSP scope check.
//
// Asserts the status code only, not the message text.
func TestPolicyTemplatesOtherClientScope403(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC)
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
	ownerKey := newAPITestKey(t, "policy-templates-other-client-scope-owner")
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
	_, err = memStore.CreateClient(ctx, Client{Name: "Client B", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}

	// Client admin invited to Client A only. Holds no role on Client B and no
	// MSP scope, so every policy template read is rejected.
	mintClientAdmin := func(email, name string) (string, string) {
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
	aCookie, aCSRF := mintClientAdmin("admin-a@clienta.test", "Admin A")

	// Owner cookie for contrast (MSP scope).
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

	validSettings := json.RawMessage(`{
		"defender": {"managed": true, "real_time_protection": true},
		"firewall": {"managed": true, "domain": {"enabled": true}}
	}`)

	// Owner creates a custom template so the list is non-empty.
	createRec := doReq(ownerCookie, ownerCSRF, http.MethodPost, "/api/v1/policy-templates", map[string]any{
		"name":        "Custom workstation",
		"description": "A custom template.",
		"settings":    validSettings,
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("owner create template: expected 201, got %d: %s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(createRec.Body).Decode(&created); err != nil {
		t.Fatalf("decode created template: %v", err)
	}
	templateID := created.ID

	// Client A admin listing policy templates gets 403 at the withMSP guard.
	// Client A cannot read the installation's templates, so it cannot read
	// another client's templates either.
	rec := doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/policy-templates", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET policy template list as Client A admin = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Client A admin getting a single template gets 403 at the withMSP guard.
	rec = doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/policy-templates/"+templateID, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET policy template as Client A admin = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Contrast: MSP admin (owner) can list templates: 200. Proves the route
	// works and the 403s above come from the MSP scope check, not from a
	// broken session or a missing route.
	rec = doReq(ownerCookie, ownerCSRF, http.MethodGet, "/api/v1/policy-templates", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET policy template list as MSP admin = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	rec = doReq(ownerCookie, ownerCSRF, http.MethodGet, "/api/v1/policy-templates/"+templateID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET policy template as MSP admin = %d, want 200: %s", rec.Code, rec.Body.String())
	}
}
