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

// TestSoftwareInstallOtherClientScope404 verifies that a client-scoped admin
// of Client A cannot create a software install command that targets a device
// belonging to Client B: the handler returns HTTP 404 "device not found in
// this client" and creates no signed command.
//
// Route: POST /api/v1/clients/{clientID}/software/install
// (router.go:1019), handled by handleCreateSoftwareInstallCommand
// (software_catalogue.go:402).
//
// The admin holds RoleClientAdmin on Client A only, so requireWriteRole passes
// for Client A and withClient admits the request. The request then reaches the
// target device lookup added to the install handler. GetDevice(clientA, devB)
// finds no device because devB belongs to clientB, so the handler returns 404
// before any signed command is created. The test fails if the device-ownership
// lookup is removed: the server would then sign an install command for a
// device outside the client.
//
// Asserts the status code only, not the message text. Reuses the owner and
// client admin minting pattern from software_other_client_scope_test.go.
func TestSoftwareInstallOtherClientScope404(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 13, 0, 0, 0, time.UTC)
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
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           memStore,
		Auth:            authSvc,
		Now:             clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Owner (MSP scope) creates Client A and Client B.
	ownerKey := newAPITestKey(t, "sw-install-other-client-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234",
		ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}

	ownerCookie, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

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
		{ID: devA, TenantID: clientA.ID, Hostname: "A-PC-01", OSName: "Windows 11 Pro", Status: "active", LastSeen: now},
		{ID: devB, TenantID: clientB.ID, Hostname: "B-PC-01", OSName: "Windows 11 Pro", Status: "active", LastSeen: now},
	} {
		if err := memStore.UpsertDevice(ctx, d); err != nil {
			t.Fatal(err)
		}
	}

	// Client admin invited to Client A only. Holds no role on Client B.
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

	// The package must be in Client A's allowed catalogue before an install
	// command for Client A can reach the device-ownership lookup. Catalogue
	// creation is MSP-owner only, so use the owner session.
	catRec := doReq(ownerCookie, ownerCSRF, http.MethodPost, "/api/v1/software-catalogue", map[string]any{
		"package_id":       "Test.PackageA",
		"source":           "winget",
		"version":          "1.0.0",
		"installer_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"display_name":     "Test Package A",
		"publisher":        "Test Publisher",
		"description":      "Test package for software install",
		"is_enabled":       true,
	})
	if catRec.Code != http.StatusCreated {
		t.Fatalf("create catalogue entry = %d: %s", catRec.Code, catRec.Body.String())
	}
	var catEntry SoftwareCatalogueEntry
	if err := json.Unmarshal(catRec.Body.Bytes(), &catEntry); err != nil {
		t.Fatal(err)
	}
	clientCatRec := doReq(ownerCookie, ownerCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software-catalogue", map[string]any{
		"catalogue_id": catEntry.ID,
	})
	if clientCatRec.Code != http.StatusCreated {
		t.Fatalf("add to client catalogue = %d: %s", clientCatRec.Code, clientCatRec.Body.String())
	}
	// Same package is allowed for Client B so the Client B admin sanity check
	// reaches passkey step-up instead of being rejected by the catalogue gate.
	clientCatRecB := doReq(ownerCookie, ownerCSRF, http.MethodPost, "/api/v1/clients/"+clientB.ID+"/software-catalogue", map[string]any{
		"catalogue_id": catEntry.ID,
	})
	if clientCatRecB.Code != http.StatusCreated {
		t.Fatalf("add to client B catalogue = %d: %s", clientCatRecB.Code, clientCatRecB.Body.String())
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

	var resp map[string]string

	// Positive control: an own-client device passes the ownership lookup. The
	// request reaches passkey step-up and is rejected there (403) because no
	// step-up proof is supplied, which proves devA was found and not 404.
	rec := doReq(adminA, adminACsrf, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software/install", installBody([]string{devA}))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("install own client device = %d, want 403 step_up_required: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("own client device response not valid JSON: %v", err)
	}
	if resp["error"] != "step_up_required" {
		t.Fatalf("own client device error = %q, want step_up_required", resp["error"])
	}

	// Cross-tenant target: Client B's device returns 404 and no signed command
	// is created for Client A. Assert the status code only, not the message text.
	rec = doReq(adminA, adminACsrf, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software/install", installBody([]string{devB}))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("install other client device = %d, want 404: %s", rec.Code, rec.Body.String())
	}

	cmds, err := memStore.ListSignedCommands(ctx, clientA.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(cmds) != 0 {
		t.Fatalf("expected no signed commands for client A, got %d", len(cmds))
	}

	// Sanity check: the route itself works. A Client B admin calling Client B's
	// own route with devB reaches passkey step-up (403), proving the 404 above
	// comes from device ownership, not from a missing withClient gate.
	adminB, adminBCsrf := mintClientAdmin("admin-b@clientb.test", "Admin B", clientB.ID)
	rec = doReq(adminB, adminBCsrf, http.MethodPost, "/api/v1/clients/"+clientB.ID+"/software/install", installBody([]string{devB}))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("install client B own device = %d, want 403 step_up_required: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("client B response not valid JSON: %v", err)
	}
	if resp["error"] != "step_up_required" {
		t.Fatalf("client B error = %q, want step_up_required", resp["error"])
	}
}
