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

// TestClientScopedAdminCannotAccessOtherClientSoftware verifies that a client
// scoped admin of Client A receives 403 on the software inventory and software
// install routes of Client B.
//
// Software inventory is served by GET /api/v1/clients/{clientID}/devices/{deviceID},
// which returns the device including its software inventory. Software install is
// POST /api/v1/clients/{clientID}/software/install. Both routes are mounted behind
// the withClient tenant-scoping middleware (router.go), so a Client A admin must
// never reach Client B's devices or command creation.
//
// The test fails if the withClient scope guard on either route is removed:
// without it, GET /clients/{B}/devices/{devB} returns the device (200 with its
// software), and POST /clients/{B}/software/install proceeds past the router, so
// the 403 assertions below no longer hold. The install route additionally calls
// requireWriteRole/CanWriteTenant as a second, independent server-side tenant check.
func TestClientScopedAdminCannotAccessOtherClientSoftware(t *testing.T) {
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

	// Installation owner (MSP scope) creates the two clients.
	ownerKey := newAPITestKey(t, "software-scope-owner")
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
			Software: []SoftwareSummary{{Name: "App A", Version: "1.0.0"}}},
		{ID: devB, TenantID: clientB.ID, Hostname: "B-PC-01", OSName: "Windows 11 Pro", Status: "active", LastSeen: now,
			Software: []SoftwareSummary{{Name: "App B", Version: "2.0.0"}}},
	} {
		if err := memStore.UpsertDevice(ctx, d); err != nil {
			t.Fatal(err)
		}
	}

	// Mint a Client Admin session scoped to the given client.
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

	hasSoftware := func(rec *httptest.ResponseRecorder) bool {
		t.Helper()
		var body struct {
			Software []struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"software"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			return false
		}
		return len(body.Software) > 0
	}

	installBody := func(targets []string) map[string]any {
		return map[string]any{
			"targets":          targets,
			"package_id":       "Test.PackageA",
			"source":           "winget",
			"version":          "1.0.0",
			"installer_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		}
	}

	// Client A admin reads its own device: software inventory visible (200).
	rec := doReq(http.MethodGet, "/api/v1/clients/"+clientA.ID+"/devices/"+devA, aCookie, aCSRF, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET Client A own device = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if !hasSoftware(rec) {
		t.Fatalf("Client A own device returned no software inventory: %s", rec.Body.String())
	}

	// Client A admin reads Client B's device: software inventory blocked (403).
	rec = doReq(http.MethodGet, "/api/v1/clients/"+clientB.ID+"/devices/"+devB, aCookie, aCSRF, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET Client B device software inventory as Client A admin = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Client B admin reads Client A's device: software inventory blocked (403).
	rec = doReq(http.MethodGet, "/api/v1/clients/"+clientA.ID+"/devices/"+devA, bCookie, bCSRF, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET Client A device software inventory as Client B admin = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Client A admin installs software on Client B: blocked (403).
	rec = doReq(http.MethodPost, "/api/v1/clients/"+clientB.ID+"/software/install", aCookie, aCSRF, installBody([]string{devB}))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST Client B software install as Client A admin = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Client B admin installs software on Client A: blocked (403).
	rec = doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software/install", bCookie, bCSRF, installBody([]string{devA}))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST Client A software install as Client B admin = %d, want 403: %s", rec.Code, rec.Body.String())
	}
}
