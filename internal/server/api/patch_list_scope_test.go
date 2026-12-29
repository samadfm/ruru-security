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

// TestPatchListClientANeverContainsClientBRows verifies that the patch list
// for Client A never contains Client B's pending update rows.
//
// The client patch list is served by GET /api/v1/clients/{clientID}/patches
// (router.go:862), mounted behind the withSession and withClient
// tenant-scoping middleware. handleClientPatches (patches.go:14) also checks
// CanAccessTenant for the requested client and requireWriteRole before any
// patch data is read from the store and assembled by buildPatchesResponse.
//
// The test saves devices with pending updates on both clients so the own-client
// 200 responses carry real patch rows. Client A's admin then reads both lists:
// Client A's own list returns 200 and every item carries Client A's client id
// and one of Client A's device ids, never Client B's. Reading Client B's list
// returns 403, so Client B's rows are never returned to Client A. Client B's
// admin reading their own list returns 200 as a contrast, proving the session
// and Client B work and the Client A result comes from tenant scoping, not from
// an empty store.
//
// The test fails if the withClient scope guard on the route is removed:
// without it Client A could read Client B's patches (HTTP 200 with Client B's
// device ids in Items). It also fails if buildPatchesResponse or
// CanAccessTenant stop scoping by tenant (Client A's Items would contain
// Client B's device id).
func TestPatchListClientANeverContainsClientBRows(t *testing.T) {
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
	ownerKey := newAPITestKey(t, "patch-list-scope-owner")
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

	// Devices with pending updates on each client give the own-client 200
	// responses real patch rows.
	devA := "dev-patch-list-a-001"
	devB := "dev-patch-list-b-001"
	for _, d := range []Device{
		{ID: devA, TenantID: clientA.ID, Hostname: "A-PC-01", OSName: "Windows 11 Pro", Status: "active", LastSeen: now,
			PendingUpdates: 1,
			PendingUpdateItems: []PendingUpdateSummary{
				{KB: "KB5048685", Title: "2026-12 Cumulative Security Update", Severity: "Critical", AgeDays: 12},
			}},
		{ID: devB, TenantID: clientB.ID, Hostname: "B-PC-01", OSName: "Windows 11 Pro", Status: "active", LastSeen: now,
			PendingUpdates: 1,
			PendingUpdateItems: []PendingUpdateSummary{
				{KB: "KB5049989", Title: "2026-12 Security Update for Client B", Severity: "Important", AgeDays: 5},
			}},
	} {
		if err := memStore.UpsertDevice(ctx, d); err != nil {
			t.Fatal(err)
		}
	}

	// Mint a client scoped admin session for the given client.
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

	doGet := func(cookie, csrf, clientID string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/clients/"+clientID+"/patches", nil)
		req.AddCookie(auth.BuildSessionCookie(cookie))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, csrf)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	itemsOf := func(rec *httptest.ResponseRecorder) []PatchReportItem {
		t.Helper()
		var body PatchesResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("parse patches response: %v", err)
		}
		return body.Items
	}

	ownsDevice := func(deviceID string, devices map[string]bool) bool {
		return devices[deviceID]
	}

	// Client A admin reads its own patches: 200, and every item carries Client
	// A's client id and one of Client A's device ids, never Client B's.
	aDevices := map[string]bool{devA: true}
	rec := doGet(aCookie, aCSRF, clientA.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET Client A own patches = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	aItems := itemsOf(rec)
	for _, it := range aItems {
		if it.ClientID != clientA.ID {
			t.Fatalf("patch item client_id = %q, want %q: %+v", it.ClientID, clientA.ID, it)
		}
		if !ownsDevice(it.DeviceID, aDevices) {
			t.Fatalf("patch item device_id = %q, not a Client A device: %+v", it.DeviceID, it)
		}
		if it.ClientID == clientB.ID || it.DeviceID == devB {
			t.Fatalf("Client A patches = %v, must not contain Client B's rows", aItems)
		}
	}
	if len(aItems) != 1 || aItems[0].KB != "KB5048685" {
		t.Fatalf("Client A patches = %v, want 1 item with KB5048685", aItems)
	}

	// Client A admin reads Client B's patches: blocked at the withClient tenant
	// scope guard (HTTP 403), so Client B's rows are never returned to Client A.
	rec = doGet(aCookie, aCSRF, clientB.ID)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET Client B patches as Client A admin = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Contrast: Client B admin reads its own patches: 200 with Client B's rows,
	// proving the session and Client B work and the Client A result comes from
	// tenant scoping, not from an empty store.
	bDevices := map[string]bool{devB: true}
	rec = doGet(bCookie, bCSRF, clientB.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET Client B own patches = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	bItems := itemsOf(rec)
	for _, it := range bItems {
		if it.ClientID != clientB.ID {
			t.Fatalf("patch item client_id = %q, want %q: %+v", it.ClientID, clientB.ID, it)
		}
		if !ownsDevice(it.DeviceID, bDevices) {
			t.Fatalf("patch item device_id = %q, not a Client B device: %+v", it.DeviceID, it)
		}
		if it.ClientID == clientA.ID || it.DeviceID == devA {
			t.Fatalf("Client B patches = %v, must not contain Client A's rows", bItems)
		}
	}
	if len(bItems) != 1 || bItems[0].KB != "KB5049989" {
		t.Fatalf("Client B patches = %v, want 1 item with KB5049989", bItems)
	}
}
