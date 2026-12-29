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

// TestClientPatchesScopeClientA403OnClientB verifies that a client scoped admin
// of Client A receives 403 on GET /api/v1/clients/{clientID}/patches for Client
// B and 200 for Client A. The 403 comes from the withClient tenant scope guard
// on the route and the CanAccessTenant check in handleClientPatches; removing
// either lets a client scoped admin read another client's patches, which this
// test rejects.
func TestClientPatchesScopeClientA403OnClientB(t *testing.T) {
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

	// Owner creates Client A and Client B.
	ownerKey := newAPITestKey(t, "patches-scope-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234",
		ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	clientA, err := memStore.CreateClient(ctx, Client{Name: "Client A"})
	if err != nil {
		t.Fatal(err)
	}
	clientB, err := memStore.CreateClient(ctx, Client{Name: "Client B"})
	if err != nil {
		t.Fatal(err)
	}

	// A device on Client A with pending updates so the own-client 200 response
	// carries real patch rows.
	_ = memStore.UpsertDevice(ctx, Device{
		ID:             "dev-patches-scope-a",
		TenantID:       clientA.ID,
		Hostname:       "A-PC-01",
		OSName:         "Windows 11",
		Online:         true,
		PendingUpdates: 1,
		PendingUpdateItems: []PendingUpdateSummary{
			{KB: "KB5048685", Title: "2026-12 Cumulative Security Update", Severity: "Critical", AgeDays: 12},
		},
	})

	// Mint a client scoped admin session for the given client.
	mintClientAdmin := func(email, name, clientID string) (string, string) {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, auth.RoleClientAdmin, []string{clientID})
		if err != nil {
			t.Fatal(err)
		}
		rID, rCh, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4210")
		if err != nil {
			t.Fatal(err)
		}
		key := newAPITestKey(t, "key-"+email)
		adm, err := authSvc.AcceptInvite(ctx, rID, tok, name, "AdminStrongPass!9876",
			key.register(t, base64.RawURLEncoding.EncodeToString(rCh), rp))
		if err != nil {
			t.Fatal(err)
		}
		ck, sess, err := authSvc.RotateSession(ctx, adm.ID, "", "", "127.0.0.1:4210", false)
		if err != nil {
			t.Fatal(err)
		}
		return ck, auth.CSRFTokenForSession(sess)
	}
	aCookie, aCSRF := mintClientAdmin("admin-a@clienta.test", "Admin A", clientA.ID)

	doGet := func(cookie, csrf, clientID string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/clients/"+clientID+"/patches", nil)
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(auth.BuildSessionCookie(cookie))
		req.Header.Set(auth.CSRFHeaderName, csrf)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Client A admin listing Client A patches returns 200. This contrast proves
	// the session works, so the 403 below comes from the tenant scope guard.
	rec := doGet(aCookie, aCSRF, clientA.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("client A admin list own patches = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	// Client A admin listing Client B patches returns 403 from the tenant scope
	// guard. Removing the withClient guard or the handler CanAccessTenant check
	// lets the admin read Client B's patches, which this test rejects.
	rec = doGet(aCookie, aCSRF, clientB.ID)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("client A admin list client B patches = %d, want 403: %s", rec.Code, rec.Body.String())
	}
}
