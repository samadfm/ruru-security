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

// TestVulnerabilitiesOtherClientScope403 verifies that a client-scoped admin of
// Client A receives HTTP 403 or 404 for the vulnerability routes of Client B,
// while their own client's CVE list returns 200.
//
// Routes:
//
//	GET /api/v1/clients/{clientID}/cves        (handleClientCVEs, router.go:866)
//	GET /api/v1/clients/{clientID}/devices/{deviceID}/cves  (handleDeviceCVEs, router.go:867)
//	GET /api/v1/clients/{clientID}/cves/{cveID}/devices  (handleCVEAffectedDevices, router.go:868)
//
// All three are mounted behind withSession and withClient (RequireClientScope),
// which rejects a caller whose session does not include the path tenant before
// the handler runs. A Client A admin is therefore rejected for Client B before
// any store access.
//
// If the withClient gate on any of these routes is removed, the handler runs
// for Client B and returns 2xx, which makes this test fail. Asserts the status
// code only, not the message text.
func TestVulnerabilitiesOtherClientScope403(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 11, 0, 0, 0, time.UTC)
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

	// Owner (MSP scope) creates Client A and Client B.
	ownerKey := newAPITestKey(t, "vuln-other-client-scope-owner")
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

	// Device on Client B for the per-device CVE route.
	devB, _ := newUUIDv4()
	if err := memStore.UpsertDevice(ctx, Device{
		ID:       devB,
		TenantID: clientB.ID,
		Hostname: "B-PC-01",
		OSName:   "Windows 11 Pro",
		Status:   "active",
		LastSeen: now,
	}); err != nil {
		t.Fatal(err)
	}

	// Mint a client-scoped admin session for Client A only. Holds no role on
	// Client B.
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
	adminA, adminACsrf := mintClientAdmin("admin-a@clienta.test", "Admin A", clientA.ID)

	doReq := func(ck, csrf string, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(auth.BuildSessionCookie(ck))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		if csrf != "" {
			req.Header.Set(auth.CSRFHeaderName, csrf)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Positive control: Client A admin reading their own CVE list gets 200. This
	// proves the session and the route work, so any rejection of Client B comes
	// from the tenant scope check.
	rec := doReq(adminA, adminACsrf, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/cves", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET own client CVEs = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	// Client B targets: the Client A admin must receive 403 or 404 for every
	// vulnerability route of Client B. The withClient gate rejects before the
	// handler runs. Assert the status code only, not the message text.
	crossTenant := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/clients/" + clientB.ID + "/cves"},
		{http.MethodGet, "/api/v1/clients/" + clientB.ID + "/devices/" + devB + "/cves"},
		{http.MethodGet, "/api/v1/clients/" + clientB.ID + "/cves/CVE-TEST-0001/devices"},
	}
	for _, c := range crossTenant {
		rec := doReq(adminA, adminACsrf, c.method, c.path, nil)
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
			t.Fatalf("%s %s: expected 403 or 404, got %d", c.method, c.path, rec.Code)
		}
	}
}
