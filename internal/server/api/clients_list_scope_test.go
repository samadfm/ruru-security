// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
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

// TestClientScopedAdminSeesOnlyOwnClientInClientsList verifies that a client
// scoped admin of Client A sees only Client A in GET /api/v1/clients and never
// Client B. The route is mounted with withSession only (router.go:702), so the
// tenant filter lives in handleListClients (router.go:3088): non MSP scoped
// actors are filtered through adm.CanAccessTenant before the list is returned.
//
// The test fails if that filter is removed: the handler would then return every
// client and a Client A admin would see Client B's row. The contrast check with
// the installation owner proves the session and store work, so any missing
// client in the client admin response comes from the tenant scope check.
func TestClientScopedAdminSeesOnlyOwnClientInClientsList(t *testing.T) {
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

	// Installation owner (MSP scope) creates Client A and Client B.
	ownerKey := newAPITestKey(t, "clients-list-scope-owner")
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

	// Client Admin invited to and accepting Client A only. The admin holds no
	// role on Client B, so the clients list must contain Client A and must not
	// contain Client B.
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

	doReq := func(cookie, csrf string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/clients", nil)
		req.AddCookie(auth.BuildSessionCookie(cookie))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, csrf)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	clientsFrom := func(rec *httptest.ResponseRecorder) []Client {
		t.Helper()
		var body struct {
			Clients []Client `json:"clients"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("parse clients list response: %v", err)
		}
		return body.Clients
	}

	// 1. Client A admin lists clients: 200 with exactly one entry, Client A.
	rec := doReq(aCookie, aCSRF)
	if rec.Code != http.StatusOK {
		t.Fatalf("client admin list clients = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	got := clientsFrom(rec)
	if len(got) != 1 {
		t.Fatalf("client admin saw %d clients, want 1 (Client A only): %v", len(got), got)
	}
	if got[0].ID != clientA.ID {
		t.Fatalf("client admin saw client %q, want Client A %q", got[0].ID, clientA.ID)
	}
	for _, c := range got {
		if c.ID == clientB.ID {
			t.Fatalf("client admin saw other client %q, must not appear", clientB.ID)
		}
	}

	// 2. Contrast: the installation owner lists clients and sees both Client A
	//    and Client B. This proves the session, store and route work, so the
	//    single-entry result in step 1 comes from the tenant scope check.
	ownerCookie, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)
	rec = doReq(ownerCookie, ownerCSRF)
	if rec.Code != http.StatusOK {
		t.Fatalf("owner list clients = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	got = clientsFrom(rec)
	if len(got) != 2 {
		t.Fatalf("owner saw %d clients, want 2 (Client A and Client B): %v", len(got), got)
	}
	ids := map[string]bool{}
	for _, c := range got {
		ids[c.ID] = true
	}
	if !ids[clientA.ID] || !ids[clientB.ID] {
		t.Fatalf("owner client list = %v, want both %q and %q", got, clientA.ID, clientB.ID)
	}
}
