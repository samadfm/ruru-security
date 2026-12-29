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

// TestDevicesListOtherClientScope verifies that the device list for a client A
// admin never contains client B devices, and that a client A admin cannot list
// client B's devices at all.
//
// GET /api/v1/clients/{clientID}/devices is mounted at router.go:943 behind
// withSession and withClient. ListDevices filters by tenant_id, so even when
// the route is reached, devices stored under another tenant are never returned.
//
// If ListDevices stops filtering by tenant_id, client B devices surface in
// client A's list and this test fails. If the withClient guard is removed, the
// cross-tenant list returns 2xx and this test fails.
//
// Asserts the status code only, not the message text.
func TestDevicesListOtherClientScope(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)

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
	ownerKey := newAPITestKey(t, "devices-list-other-client-owner")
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

	// One device per client.
	devA, err := newUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	devB, err := newUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []Device{
		{ID: devA, TenantID: clientA.ID, Hostname: "A-PC-01", OSName: "Windows 11 Pro", Status: "active", LastSeen: now},
		{ID: devB, TenantID: clientB.ID, Hostname: "B-PC-01", OSName: "Windows 11 Pro", Status: "active", LastSeen: now},
	} {
		if err := memStore.UpsertDevice(ctx, d); err != nil {
			t.Fatal(err)
		}
	}

	// Mint a client scoped admin session for Client A only.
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

	doReq := func(ck, csrf string, method, path string) *httptest.ResponseRecorder {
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

	deviceIDs := func(rec *httptest.ResponseRecorder) []string {
		t.Helper()
		var body struct {
			Devices []struct {
				ID string `json:"id"`
			} `json:"devices"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("parse device list: %v", err)
		}
		ids := make([]string, 0, len(body.Devices))
		for _, d := range body.Devices {
			ids = append(ids, d.ID)
		}
		return ids
	}

	// Positive control: Client A admin lists Client A devices: 200. The list
	// contains devA but never devB.
	rec := doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/devices")
	if rec.Code != http.StatusOK {
		t.Fatalf("client A admin list own devices = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	got := deviceIDs(rec)
	for _, id := range got {
		if id == devB {
			t.Fatalf("client A admin list contains client B device %q: %v", devB, got)
		}
	}
	foundA := false
	for _, id := range got {
		if id == devA {
			foundA = true
			break
		}
	}
	if !foundA {
		t.Fatalf("client A admin list = %v, want device %q present", got, devA)
	}

	// Client A admin lists Client B devices: 403 or 404 from the withClient
	// scope guard. The list never contains client B devices.
	rec = doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/clients/"+clientB.ID+"/devices")
	if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
		t.Fatalf("client A admin list client B devices = %d, want 403 or 404: %s", rec.Code, rec.Body.String())
	}
}
