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

// TestPolicyTemplateListClientANeverContainsClientBRows verifies that the
// policy template list for Client A never contains Client B's rows.
//
// GET /api/v1/policy-templates (router.go:985) is mounted behind withSession
// and withMSP (RequireMSPScope). handleListPolicyTemplates lists templates
// through Store.ListPolicyTemplates, but the route is only reachable by
// MSP-scoped admins. A client-scoped admin of Client A receives 403, so
// Client A's admin can never read the template list and can never see Client
// B's template rows.
//
// The test sets up Client A and Client B, mints a Client A admin session, and
// requests the list: 403 at the withMSP guard. It also requests a single
// template: 403 at the same guard. The MSP admin contrast (200) proves the
// route works and the block comes from the MSP scope check, not from a broken
// session or a missing route.
//
// The test fails if the withMSP middleware on the list route is removed:
// without it, a Client A admin reaches the handler (HTTP 200) and can read
// templates, including Client B's rows, so the 403 assertions fail.
func TestPolicyTemplateListClientANeverContainsClientBRows(t *testing.T) {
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
	ownerKey := newAPITestKey(t, "policy-template-list-scope-owner")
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

	// Owner creates custom templates so the list is non-empty.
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
	templateA := createTemplate("Client A workstation")
	templateB := createTemplate("Client B workstation")

	// Client A admin listing policy templates gets 403 at the withMSP guard.
	// Client A's admin can never read the template list, so it can never
	// contain Client B's template rows.
	rec := doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/policy-templates", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET policy template list as Client A admin = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Client A admin reading a single template gets 403 at the withMSP guard.
	rec = doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/policy-templates/"+templateA, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET Client A template as Client A admin = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Client B admin listing policy templates gets 403 at the withMSP guard,
	// so Client B's admin cannot read Client A's rows either.
	rec = doReq(bCookie, bCSRF, http.MethodGet, "/api/v1/policy-templates", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET policy template list as Client B admin = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Contrast: MSP admin (owner) can list templates: 200. The list contains
	// the templates just created, proving the route works and the store is not
	// empty; the 403s above come from the MSP scope check.
	rec = doReq(ownerCookie, ownerCSRF, http.MethodGet, "/api/v1/policy-templates", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET policy template list as MSP admin = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var list struct {
		Templates []PolicyTemplate `json:"templates"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("parse policy template list: %v", err)
	}
	ids := make(map[string]bool, len(list.Templates))
	for _, tmpl := range list.Templates {
		ids[tmpl.ID] = true
		if tmpl.TenantID != "" {
			t.Fatalf("template %q has tenant_id %q, want installation-scoped empty tenant_id", tmpl.ID, tmpl.TenantID)
		}
	}
	if !ids[templateA] || !ids[templateB] {
		t.Fatalf("policy template list = %v, want both templates %q and %q present", ids, templateA, templateB)
	}
}
