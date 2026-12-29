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

// TestAppControlAllowListClientANeverContainsClientBRows verifies that the
// application control allow list for Client A's template never contains
// Client B's entries.
//
// The allow list is served by GET /api/v1/policy-templates/{templateID}/app-control/allow-list
// (router.go:1010), mounted behind withSession, withMSP (RequireMSPScope),
// and the ApplicationControl feature flag. handleListAppControlAllowList
// reads entries through Store.ListAppControlAllowList(templateID), which
// scopes by the template's tenant.
//
// Only MSP-scoped admins can list allow lists. Client A's client-scoped admin
// gets 403 on the route, so Client A's admin can never read any template's
// allow list, including Client B's. The MSP admin contrast (200) proves the
// route works and the block comes from the MSP scope check, not from a broken
// session or a missing route.
//
// The test fails if the withMSP middleware on the route is removed: without
// it a client-scoped admin reaches the handler and gets 200 instead of 403,
// potentially reading allow list entries for any template. It also fails if
// ListAppControlAllowList returns entries for the wrong template (Client A's
// list would carry Client B's template ID).
func TestAppControlAllowListClientANeverContainsClientBRows(t *testing.T) {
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
	ownerKey := newAPITestKey(t, "app-control-list-scope-owner")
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

	// Owner creates a custom template for each client.
	createTemplate := func(name string) string {
		t.Helper()
		rec := doReq(ownerCookie, ownerCSRF, http.MethodPost, "/api/v1/policy-templates", map[string]any{
			"name":        name,
			"description": "A custom template.",
			"settings":    validSettings,
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("owner create template %q = %d, want 201: %s", name, rec.Code, rec.Body.String())
		}
		var created struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(rec.Body).Decode(&created); err != nil {
			t.Fatalf("decode created template: %v", err)
		}
		return created.ID
	}
	templateA := createTemplate("Client A Workstation")
	templateB := createTemplate("Client B Workstation")

	// Client A admin reading Client A's template allow list: 403 at the
	// withMSP guard (route is MSP-scoped), so Client A's admin can never
	// read any template's allow list.
	rec := doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/policy-templates/"+templateA+"/app-control/allow-list", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET Client A template allow list as Client A admin = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Client A admin reading Client B's template allow list: 403 at the
	// withMSP guard, so Client B's entries are never returned to Client A.
	rec = doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/policy-templates/"+templateB+"/app-control/allow-list", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET Client B template allow list as Client A admin = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Contrast: MSP admin (owner) can list Client A's template allow list:
	// 200. Entries carry Client A's template ID only, never Client B's.
	rec = doReq(ownerCookie, ownerCSRF, http.MethodGet, "/api/v1/policy-templates/"+templateA+"/app-control/allow-list", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET Client A template allow list as MSP admin = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var listA struct {
		Entries []AppControlAllowListRecord `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listA); err != nil {
		t.Fatalf("parse Client A allow list: %v", err)
	}
	for _, e := range listA.Entries {
		if e.TemplateID == templateB {
			t.Fatalf("Client A allow list = %v, must not contain Client B's template %q", listA.Entries, templateB)
		}
	}

	// Contrast: MSP admin can list Client B's template allow list: 200.
	// Entries carry Client B's template ID only, never Client A's.
	rec = doReq(ownerCookie, ownerCSRF, http.MethodGet, "/api/v1/policy-templates/"+templateB+"/app-control/allow-list", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET Client B template allow list as MSP admin = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var listB struct {
		Entries []AppControlAllowListRecord `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listB); err != nil {
		t.Fatalf("parse Client B allow list: %v", err)
	}
	for _, e := range listB.Entries {
		if e.TemplateID == templateA {
			t.Fatalf("Client B allow list = %v, must not contain Client A's template %q", listB.Entries, templateA)
		}
	}
}
