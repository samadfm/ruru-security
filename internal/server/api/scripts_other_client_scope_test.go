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

// TestScriptsOtherClientScope403 verifies that a client-scoped admin of Client A
// receives HTTP 403 or 404 for the script resources of Client B, while their own
// client's script resources return 200.
//
// Routes:
//
//	GET /api/v1/clients/{clientID}/script-library  (handleListClientScriptLibrary, router.go:1086)
//	GET /api/v1/clients/{clientID}/scripts/executions  (handleListScriptExecutions, router.go:1090)
//	GET /api/v1/clients/{clientID}/devices/{deviceID}/scripts/executions  (handleListDeviceScriptExecutions, router.go:1091)
//
// All three routes are mounted behind withSession and withClient, which rejects a
// caller whose session does not include the path tenant before the handler runs.
// A Client A admin is therefore rejected for Client B before any store access.
//
// If the withClient gate on any of these routes is removed, the handler runs for
// Client B and returns HTTP 200 with Client B's scripts or executions, which makes
// this test fail. Asserts the status code only, not the message text.
func TestScriptsOtherClientScope403(t *testing.T) {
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
	ownerKey := newAPITestKey(t, "scripts-other-client-scope-owner")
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

	// A script and a device in each client, plus an execution per device.
	scriptAID, _ := newUUIDv4()
	scriptBID, _ := newUUIDv4()
	deviceAID, _ := newUUIDv4()
	deviceBID, _ := newUUIDv4()

	for _, rec := range []ScriptLibraryRecord{
		{ID: scriptAID, TenantID: clientA.ID, Name: "Client A script", ScriptType: "powershell", IsBuiltin: false, CreatedBy: owner.ID, CreatedAt: now},
		{ID: scriptBID, TenantID: clientB.ID, Name: "Client B script", ScriptType: "powershell", IsBuiltin: false, CreatedBy: owner.ID, CreatedAt: now},
	} {
		if _, err := memStore.CreateScriptLibrary(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []Device{
		{ID: deviceAID, TenantID: clientA.ID, Hostname: "A-PC-01", OSName: "Windows 11 Pro", Status: "active", LastSeen: now},
		{ID: deviceBID, TenantID: clientB.ID, Hostname: "B-PC-01", OSName: "Windows 11 Pro", Status: "active", LastSeen: now},
	} {
		if err := memStore.UpsertDevice(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	for _, rec := range []ScriptExecutionRecord{
		{TenantID: clientA.ID, ScriptID: scriptAID, ScriptVersion: 1, DeviceID: deviceAID, Status: "completed", CreatedAt: now},
		{TenantID: clientB.ID, ScriptID: scriptBID, ScriptVersion: 1, DeviceID: deviceBID, Status: "completed", CreatedAt: now},
	} {
		if err := memStore.RecordScriptExecution(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}

	// Mint a client-scoped admin session for Client A only.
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

	// Positive control: Client A admin listing their own client script library gets 200
	// and sees Client A's script, not Client B's.
	rec := doReq(adminA, adminACsrf, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/script-library", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET own client script library = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var ownLib struct {
		Scripts []struct {
			ID string `json:"id"`
		} `json:"scripts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &ownLib); err != nil {
		t.Fatalf("parse own script library: %v", err)
	}
	foundA := false
	for _, s := range ownLib.Scripts {
		if s.ID == scriptAID {
			foundA = true
		}
	}
	if !foundA {
		t.Fatalf("Client A's script library does not contain its own script %s", scriptAID)
	}

	// Positive control: Client A admin listing their own script executions gets 200.
	rec = doReq(adminA, adminACsrf, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/scripts/executions", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET own script executions = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	// Positive control: Client A admin listing device A's script executions gets 200.
	rec = doReq(adminA, adminACsrf, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/devices/"+deviceAID+"/scripts/executions", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET own device script executions = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	// Client B targets: the Client A admin must receive 403 or 404 for every script
	// operation on Client B. The withClient gate rejects before the store runs.
	// Assert the status code only, not the message text.
	crossTenant := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/clients/" + clientB.ID + "/script-library"},
		{http.MethodGet, "/api/v1/clients/" + clientB.ID + "/scripts/executions"},
		{http.MethodGet, "/api/v1/clients/" + clientB.ID + "/devices/" + deviceBID + "/scripts/executions"},
	}
	for _, c := range crossTenant {
		rec := doReq(adminA, adminACsrf, c.method, c.path, nil)
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
			t.Fatalf("%s %s: expected 403 or 404, got %d", c.method, c.path, rec.Code)
		}
	}
}
