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

// TestFleetHealthListReturnsOnlyClientADevices verifies that GET /api/v1/health
// for a viewer scoped to Client A returns only Client A's devices, never Client
// B's devices.
//
// Route: GET /api/v1/health (router.go:694, behind withSession only).
//
// handleFleetHealth lists every client but skips tenants the caller cannot
// access (admin.CanAccessTenant at health.go:58), so a Client A viewer must see
// exactly one device: Client A's. The test fails if that tenant check is
// removed: the viewer would then see Client B's device too (DevicesTotal = 2,
// and Client B's id in rule AffectedDeviceIDs).
func TestFleetHealthListReturnsOnlyClientADevices(t *testing.T) {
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
	ownerKey := newAPITestKey(t, "health-list-owner")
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

	deviceA := Device{ID: "health-list-device-a", TenantID: clientA.ID, Hostname: "A-PC-01", OSName: "Windows 11", LastSeen: now}
	deviceB := Device{ID: "health-list-device-b", TenantID: clientB.ID, Hostname: "B-PC-01", OSName: "Windows 11", LastSeen: now}
	for _, d := range []Device{deviceA, deviceB} {
		if err := memStore.UpsertDevice(ctx, d); err != nil {
			t.Fatal(err)
		}
	}

	// Viewer invited to Client A only. Holds no role on Client B.
	mintViewer := func(email, name, clientID string) (string, string) {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, auth.RoleViewer, []string{clientID})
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
	aCookie, aCSRF := mintViewer("viewer-a@clienta.test", "Viewer A", clientA.ID)

	doReq := func(cookie, csrf string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
		req.AddCookie(auth.BuildSessionCookie(cookie))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, csrf)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Client A viewer's health list contains exactly Client A's device.
	rec := doReq(aCookie, aCSRF)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET health for Client A viewer = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var fleet healthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &fleet); err != nil {
		t.Fatalf("parse health list: %v", err)
	}
	if fleet.Coverage.DevicesTotal != 1 {
		t.Fatalf("Client A viewer saw %d devices, want only Client A", fleet.Coverage.DevicesTotal)
	}
	for _, rule := range fleet.Rules {
		for _, id := range rule.AffectedDeviceIDs {
			if id == deviceB.ID {
				t.Fatalf("rule %s leaked Client B's device %q to Client A viewer", rule.ID, id)
			}
		}
	}

	// Contrast: Client B viewer sees exactly Client B's device, proving the
	// session and Client B work, so the Client A result comes from tenant
	// scoping, not from an empty or broken health list.
	bCookie, bCSRF := mintViewer("viewer-b@clientb.test", "Viewer B", clientB.ID)
	rec = doReq(bCookie, bCSRF)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET health for Client B viewer = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &fleet); err != nil {
		t.Fatalf("parse health list: %v", err)
	}
	if fleet.Coverage.DevicesTotal != 1 {
		t.Fatalf("Client B viewer saw %d devices, want only Client B", fleet.Coverage.DevicesTotal)
	}
	for _, rule := range fleet.Rules {
		for _, id := range rule.AffectedDeviceIDs {
			if id == deviceA.ID {
				t.Fatalf("rule %s leaked Client A's device %q to Client B viewer", rule.ID, id)
			}
		}
	}
}
