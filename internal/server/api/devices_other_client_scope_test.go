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

// TestClientScopedAdminGets404OnOtherClientDeviceDetail verifies that a client
// scoped admin of Client A cannot read the device detail of a device belonging
// to Client B through GET /api/v1/clients/{clientID}/devices/{deviceID}.
//
// The route is mounted at router.go:944 behind withSession and withClient.
// withClient passes because the URL names Client A (which the session can
// access), then handleGetDevice calls Store.GetDevice(clientA, deviceB). The
// MemStore keys devices by tenant_id, so a device stored under Client B is not
// found under Client A and the handler returns HTTP 404 "device not found".
//
// The test fails if GetDevice is changed to search across tenants: the
// cross-tenant device would then be found and return 200 instead of 404.
func TestClientScopedAdminGets404OnOtherClientDeviceDetail(t *testing.T) {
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

	// Installation owner (MSP scope) creates Client A and Client B.
	ownerKey := newAPITestKey(t, "device-other-client-scope-owner")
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

	// One device in each client.
	devA, err := newUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	devB, err := newUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	if err := memStore.UpsertDevice(ctx, Device{ID: devA, TenantID: clientA.ID, Hostname: "A-PC-01", OSName: "Windows 11", Status: "active", LastSeen: now}); err != nil {
		t.Fatal(err)
	}
	if err := memStore.UpsertDevice(ctx, Device{ID: devB, TenantID: clientB.ID, Hostname: "B-PC-01", OSName: "Windows 11", Status: "active", LastSeen: now}); err != nil {
		t.Fatal(err)
	}

	// Mint a client scoped admin session for Client A.
	mintSession := func(email, name, clientID string) (string, string) {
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
	aCookie, aCSRF := mintSession("admin-a@clienta.test", "Admin A", clientA.ID)

	doReq := func(method, path string, ck, csrf string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, nil)
		req.AddCookie(auth.BuildSessionCookie(ck))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, csrf)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Positive control: Client A admin reads its own device: 200.
	if rec := doReq(http.MethodGet, "/api/v1/clients/"+clientA.ID+"/devices/"+devA, aCookie, aCSRF); rec.Code != http.StatusOK {
		t.Fatalf("GET own client's device = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	// Client A admin reads Client B's device through Client A's route:
	// withClient passes (clientA is accessible), GetDevice(clientA, devB)
	// returns not found because devB is stored under clientB's tenant key,
	// handler returns 404.
	if rec := doReq(http.MethodGet, "/api/v1/clients/"+clientA.ID+"/devices/"+devB, aCookie, aCSRF); rec.Code != http.StatusNotFound {
		t.Fatalf("GET other client's device through own client's route = %d, want 404: %s", rec.Code, rec.Body.String())
	}
}
