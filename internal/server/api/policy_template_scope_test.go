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

// TestClientScopedAdminGets403OnOtherClientPolicyTemplates verifies that a
// client scoped admin of Client A receives 403 on policy template routes,
// which are installation-scoped (MSP Owner only) and mounted behind withMSP
// (RequireMSPScope). A client-scoped admin is not an MSP admin, so they can
// never read, create, update or delete templates for any client, including
// Client B.
//
// The test fails if the withMSP middleware on the policy template routes is
// removed or bypassed: without it a client-scoped admin reaches the handler
// and GET returns 200 (list or get) instead of 403. The MSP owner contrast
// (200 on the same routes) proves the route works and the block comes from
// the MSP scope check, not from a broken session or a missing route.
func TestClientScopedAdminGets403OnOtherClientPolicyTemplates(t *testing.T) {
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

	// Installation owner (MSP scope) creates Client A.
	ownerKey := newAPITestKey(t, "policy-template-scope-owner")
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
	// Client Admin invited to Client A only. The admin is not MSP scope, so
	// every policy template request is rejected, for Client A or for Client B.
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

	// Owner creates a custom template used by the get/update/delete cases.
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
	if rec := doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/policy-templates", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("list policy templates as client admin = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Client A admin getting a template gets 403 at the withMSP guard.
	if rec := doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/policy-templates/"+templateID, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("get policy template as client admin = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Client A admin creating a template gets 403 at the withMSP guard.
	if rec := doReq(aCookie, aCSRF, http.MethodPost, "/api/v1/policy-templates", map[string]any{
		"name":     "Client A template",
		"settings": validSettings,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("create policy template as client admin = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Client A admin updating a template gets 403 at the withMSP guard.
	if rec := doReq(aCookie, aCSRF, http.MethodPatch, "/api/v1/policy-templates/"+templateID+"?change_summary=rename", map[string]any{
		"name":     "Renamed",
		"settings": validSettings,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("update policy template as client admin = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Client A admin deleting a template gets 403 at the withMSP guard.
	if rec := doReq(aCookie, aCSRF, http.MethodDelete, "/api/v1/policy-templates/"+templateID, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("delete policy template as client admin = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Contrast: MSP admin (owner) can list templates (200). Proves the route
	// works and the 403s above come from the MSP scope check, not from a
	// broken session or a missing route.
	if rec := doReq(ownerCookie, ownerCSRF, http.MethodGet, "/api/v1/policy-templates", nil); rec.Code != http.StatusOK {
		t.Fatalf("list policy templates as MSP admin = %d, want 200: %s", rec.Code, rec.Body.String())
	}
}
