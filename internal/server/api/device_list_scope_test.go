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

// TestClientDeviceListScopeIsolation verifies that the device list endpoint
// filters devices by the caller's client scope. Two clients and two client
// scoped admins are created; each admin may list only their own client's
// devices and receives 403 for the other client. The 403 comes from the
// withClient guard on GET /api/v1/clients/{clientID}/devices; removing that
// guard lets a client scoped admin list another client's devices, which this
// test rejects. ListDevices also filters by tenant_id, so a store bypass would
// surface as the wrong device count in the 200 response.
func TestClientDeviceListScopeIsolation(t *testing.T) {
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

	// Installation owner (MSP scope) creates the two clients.
	ownerKey := newAPITestKey(t, "device-scope-owner")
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

	devA1, _ := newUUIDv4()
	devA2, _ := newUUIDv4()
	devB1, _ := newUUIDv4()
	devB2, _ := newUUIDv4()
	for _, d := range []Device{
		{ID: devA1, TenantID: clientA.ID, Hostname: "A-PC-01", OSName: "Windows 11 Pro", Status: "active", LastSeen: now},
		{ID: devA2, TenantID: clientA.ID, Hostname: "A-PC-02", OSName: "Windows 11 Pro", Status: "active", LastSeen: now},
		{ID: devB1, TenantID: clientB.ID, Hostname: "B-PC-01", OSName: "Windows 11 Pro", Status: "active", LastSeen: now},
		{ID: devB2, TenantID: clientB.ID, Hostname: "B-PC-02", OSName: "Windows 11 Pro", Status: "active", LastSeen: now},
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
	bCookie, bCSRF := mintClientAdmin("admin-b@clientb.test", "Admin B", clientB.ID)

	// doList GETs the device list for clientID as the caller with the given session.
	doList := func(cookie, csrf, clientID string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/clients/"+clientID+"/devices", nil)
		req.AddCookie(auth.BuildSessionCookie(cookie))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, csrf)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// deviceIDs returns the device ids in a 200 device list response.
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

	// Client A admin lists Client A devices: sees only A's devices.
	rec := doList(aCookie, aCSRF, clientA.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("client A admin list own devices = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	got := deviceIDs(rec)
	if len(got) != 2 || !deviceIDInList(got, devA1) || !deviceIDInList(got, devA2) {
		t.Errorf("client A admin saw devices %v, want only %q and %q", got, devA1, devA2)
	}

	// Client A admin lists Client B devices: 403 from the withClient scope guard.
	rec = doList(aCookie, aCSRF, clientB.ID)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("client A admin list client B devices = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Client B admin lists Client B devices: sees only B's devices.
	rec = doList(bCookie, bCSRF, clientB.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("client B admin list own devices = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	got = deviceIDs(rec)
	if len(got) != 2 || !deviceIDInList(got, devB1) || !deviceIDInList(got, devB2) {
		t.Errorf("client B admin saw devices %v, want only %q and %q", got, devB1, devB2)
	}

	// Client B admin lists Client A devices: 403 from the withClient scope guard.
	rec = doList(bCookie, bCSRF, clientA.ID)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("client B admin list client A devices = %d, want 403: %s", rec.Code, rec.Body.String())
	}
}

func deviceIDInList(ids []string, want string) bool {
	for _, id := range ids {
		if id == want {
			return true
		}
	}
	return false
}
