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

// TestSoftwareInventoryClientANeverContainsClientBRows verifies that the
// software inventory of Client A never contains Client B's software rows.
//
// Software inventory is served by GET /api/v1/clients/{clientID}/devices/{deviceID}
// (router.go:944), mounted behind the withClient tenant-scoping middleware.
// handleGetDevice (router.go:4084) reads the device through Store.GetDevice
// (clientID, deviceID), so a Client A admin can only see devices and software
// rows belonging to Client A.
//
// The test fails if the withClient scope guard on the device route is removed:
// without it, Client A can read Client B's device and its software (HTTP 200
// with Client B's app name) instead of HTTP 403. The absence assertion on
// Client A's own device also fails if Client B's row leaked into it.
func TestSoftwareInventoryClientANeverContainsClientBRows(t *testing.T) {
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

	ownerKey := newAPITestKey(t, "software-inventory-owner")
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

	devA, _ := newUUIDv4()
	devB, _ := newUUIDv4()
	for _, d := range []Device{
		{ID: devA, TenantID: clientA.ID, Hostname: "A-PC-01", OSName: "Windows 11 Pro", Status: "active", LastSeen: now,
			Software: []SoftwareSummary{{Name: "Ruru Client A App", Version: "1.0.0"}}},
		{ID: devB, TenantID: clientB.ID, Hostname: "B-PC-01", OSName: "Windows 11 Pro", Status: "active", LastSeen: now,
			Software: []SoftwareSummary{{Name: "Ruru Client B App", Version: "2.0.0"}}},
	} {
		if err := memStore.UpsertDevice(ctx, d); err != nil {
			t.Fatal(err)
		}
	}

	mintClientAdmin := func(email, name, clientID string) (string, string) {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, auth.RoleClientAdmin, []string{clientID})
		if err != nil {
			t.Fatal(err)
		}
		chID, ch, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4210")
		if err != nil {
			t.Fatal(err)
		}
		key := newAPITestKey(t, "key-"+email)
		adm, err := authSvc.AcceptInvite(ctx, chID, tok, name, "AdminStrongPass!9876",
			key.register(t, base64.RawURLEncoding.EncodeToString(ch), rp))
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

	doReq := func(method, path string, ck, csrf string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatalf("encode body: %v", err)
			}
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(auth.BuildSessionCookie(ck))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set("Content-Type", "application/json")
		if csrf != "" {
			req.Header.Set(auth.CSRFHeaderName, csrf)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	softwareNames := func(rec *httptest.ResponseRecorder) []string {
		t.Helper()
		var body struct {
			Software []SoftwareSummary `json:"software"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("parse device response: %v", err)
		}
		out := make([]string, 0, len(body.Software))
		for _, s := range body.Software {
			out = append(out, s.Name)
		}
		return out
	}

	has := func(names []string, want string) bool {
		t.Helper()
		for _, n := range names {
			if n == want {
				return true
			}
		}
		return false
	}

	// Client A admin reads its own device: software contains Client A's app and
	// never Client B's app (HTTP 200).
	rec := doReq(http.MethodGet, "/api/v1/clients/"+clientA.ID+"/devices/"+devA, aCookie, aCSRF, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET Client A own device = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	names := softwareNames(rec)
	if !has(names, "Ruru Client A App") {
		t.Fatalf("Client A own device software = %v, want Ruru Client A App present", names)
	}
	if has(names, "Ruru Client B App") {
		t.Fatalf("Client A own device software = %v, must not contain Client B's app", names)
	}

	// Client A admin reads Client B's device: blocked (HTTP 403), so Client B's
	// software rows are never returned to Client A.
	rec = doReq(http.MethodGet, "/api/v1/clients/"+clientB.ID+"/devices/"+devB, aCookie, aCSRF, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET Client B device software inventory as Client A admin = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Contrast: Client B admin reads its own device: software contains Client B's
	// app (HTTP 200), proving the session and Client B work and the Client A
	// result comes from tenant scoping.
	rec = doReq(http.MethodGet, "/api/v1/clients/"+clientB.ID+"/devices/"+devB, bCookie, bCSRF, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET Client B own device = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	bNames := softwareNames(rec)
	if !has(bNames, "Ruru Client B App") {
		t.Fatalf("Client B own device software = %v, want Ruru Client B App present", bNames)
	}
}
