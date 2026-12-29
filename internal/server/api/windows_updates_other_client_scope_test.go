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

// TestWindowsUpdatesOtherClientScope verifies that a client scoped admin of
// Client A receives HTTP 403 or 404 for every windows update route of Client
// B, while their own client's windows update routes work.
//
// All windows update routes are mounted behind withSession and withClient
// (router.go:875-891), which reject a caller whose session does not include
// the path tenant before the handler runs. A Client A admin holds no role on
// Client B, so the cross-tenant calls are rejected before any store access.
//
// Positive controls confirm the Client A admin can read and write in their own
// client, proving the setup is not broken. The mutating cross-tenant cases
// mint valid step-up proofs so the rejection comes from the tenant scope check
// rather than from a bad step-up payload. If the withClient gate on any of
// these routes is removed or bypassed, the handler runs for Client B and can
// return 2xx, which makes this test fail.
//
// Asserts the status code only, not the message text.
func TestWindowsUpdatesOtherClientScope(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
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

	// Installation owner (MSP scope) creates Client A and Client B.
	ownerKey := newAPITestKey(t, "windows-other-client-owner")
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

	// One device per client, used as install targets.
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

	// UUIDs used as the ring and window targets in the Client B paths. The
	// records do not need to exist in the store: stepup/begin validates the
	// payload shape only, and the withClient guard rejects before the handler
	// ever touches the store.
	ringID, _ := newUUIDv4()
	windowID, _ := newUUIDv4()

	// Client A admin, scoped only to Client A.
	mintClientAdmin := func(email, name, clientID string) (string, string, *apiTestKey) {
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
		return ck, auth.CSRFTokenForSession(sess), key
	}
	adminAck, adminAcsrf, adminAKey := mintClientAdmin("admin-a@clienta.test", "Admin A", clientA.ID)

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
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// mintStepUp mints a valid step-up proof as the Client A admin for an
	// action whose payload names targetClientID. stepup/begin does not check
	// caller tenant scope, so the proof is valid for Client B too; the only
	// thing blocking the cross-tenant call is withClient.
	mintStepUp := func(actionType string, payload map[string]any) *auth.ActionStepUpProof {
		t.Helper()
		rec := doReq(adminAck, adminAcsrf, http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": actionType,
			"payload":     payload,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin %s: %d %s", actionType, rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return &auth.ActionStepUpProof{StepUpID: out.StepUpID, Assertion: adminAKey.assert(t, out.Challenge, rp)}
	}

	assertIsolation := func(rec *httptest.ResponseRecorder, what string) {
		t.Helper()
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
			t.Fatalf("%s = %d, want 403 or 404: %s", what, rec.Code, rec.Body.String())
		}
	}

	// Positive controls: the Client A admin can read and write in their own
	// client. This confirms the setup is not broken and that the 403/404s
	// below come from tenant scoping, not from a globally rejected admin.
	if rec := doReq(adminAck, adminAcsrf, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/updates/approvals", nil); rec.Code != http.StatusOK {
		t.Fatalf("list own approvals: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(adminAck, adminAcsrf, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/updates/rings", nil); rec.Code != http.StatusOK {
		t.Fatalf("list own rings: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(adminAck, adminAcsrf, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/updates/windows", nil); rec.Code != http.StatusOK {
		t.Fatalf("list own windows: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(adminAck, adminAcsrf, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/updates/status", nil); rec.Code != http.StatusOK {
		t.Fatalf("list own status: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	if rec := doReq(adminAck, adminAcsrf, http.MethodPut, "/api/v1/clients/"+clientA.ID+"/updates/approvals", map[string]any{
		"kb":       "KB5048685",
		"decision": "pending",
		"stepup":   mintStepUp(StepUpActionUpdateApproval, map[string]any{"client_id": clientA.ID, "kb": "KB5048685", "decision": "pending"}),
	}); rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("set own approval: expected 2xx, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(adminAck, adminAcsrf, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/updates/rings", map[string]any{
		"name":        "Client A ring",
		"description": "",
		"order_index": 0,
		"site_id":     "",
		"tags":        []string{},
		"device_ids":  []string{},
		"stepup":      mintStepUp(StepUpActionUpdateRingCreate, map[string]any{"client_id": clientA.ID, "name": "Client A ring", "description": "", "order_index": 0, "site_id": "", "tags": []string{}, "device_ids": []string{}}),
	}); rec.Code != http.StatusCreated {
		t.Fatalf("create own ring: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(adminAck, adminAcsrf, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/updates/windows", map[string]any{
		"name":             "Client A window",
		"schedule_type":    "weekly",
		"window_start_utc": "02:00",
		"window_end_utc":   "06:00",
		"reboot_policy":    "if_required",
		"enabled":          false,
		"stepup":           mintStepUp(StepUpActionMaintenanceWindowCreate, map[string]any{"client_id": clientA.ID, "name": "Client A window", "schedule_type": "weekly", "window_start_utc": "02:00", "window_end_utc": "06:00", "reboot_policy": "if_required", "enabled": false}),
	}); rec.Code != http.StatusCreated {
		t.Fatalf("create own window: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(adminAck, adminAcsrf, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/updates/install", map[string]any{
		"targets": []string{devA},
		"kb":      "KB5048685",
		"stepup":  mintStepUp(StepUpActionWindowsUpdateInstall, map[string]any{"client_id": clientA.ID, "device_id": devA, "kb": "KB5048685", "target_count": 1, "target_ids": []string{devA}}),
	}); rec.Code != http.StatusCreated {
		t.Fatalf("install own update: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}

	// Client B targets: the Client A admin must receive 403 or 404 for every
	// windows update operation on Client B. Valid step-up proofs are minted so
	// the rejection comes from the tenant scope check, not from step-up.
	crossTenant := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/clients/" + clientB.ID + "/updates/approvals", nil},
		{http.MethodGet, "/api/v1/clients/" + clientB.ID + "/updates/rings", nil},
		{http.MethodGet, "/api/v1/clients/" + clientB.ID + "/updates/windows", nil},
		{http.MethodGet, "/api/v1/clients/" + clientB.ID + "/updates/status", nil},
		{http.MethodPut, "/api/v1/clients/" + clientB.ID + "/updates/approvals", map[string]any{
			"kb":       "KB5048685",
			"decision": "pending",
			"stepup":   mintStepUp(StepUpActionUpdateApproval, map[string]any{"client_id": clientB.ID, "kb": "KB5048685", "decision": "pending"}),
		}},
		{http.MethodPost, "/api/v1/clients/" + clientB.ID + "/updates/rings", map[string]any{
			"name":        "Client B ring",
			"description": "",
			"order_index": 0,
			"site_id":     "",
			"tags":        []string{},
			"device_ids":  []string{},
			"stepup":      mintStepUp(StepUpActionUpdateRingCreate, map[string]any{"client_id": clientB.ID, "name": "Client B ring", "description": "", "order_index": 0, "site_id": "", "tags": []string{}, "device_ids": []string{}}),
		}},
		{http.MethodPatch, "/api/v1/clients/" + clientB.ID + "/updates/rings/" + ringID, map[string]any{
			"name":   "Client B ring renamed",
			"stepup": mintStepUp(StepUpActionUpdateRingUpdate, map[string]any{"client_id": clientB.ID, "ring_id": ringID, "name": "Client B ring renamed"}),
		}},
		{http.MethodDelete, "/api/v1/clients/" + clientB.ID + "/updates/rings/" + ringID, map[string]any{
			"stepup": mintStepUp(StepUpActionUpdateRingDelete, map[string]any{"client_id": clientB.ID, "ring_id": ringID}),
		}},
		{http.MethodPost, "/api/v1/clients/" + clientB.ID + "/updates/windows", map[string]any{
			"name":             "Client B window",
			"schedule_type":    "weekly",
			"window_start_utc": "02:00",
			"window_end_utc":   "06:00",
			"reboot_policy":    "if_required",
			"enabled":          false,
			"stepup":           mintStepUp(StepUpActionMaintenanceWindowCreate, map[string]any{"client_id": clientB.ID, "name": "Client B window", "schedule_type": "weekly", "window_start_utc": "02:00", "window_end_utc": "06:00", "reboot_policy": "if_required", "enabled": false}),
		}},
		{http.MethodPatch, "/api/v1/clients/" + clientB.ID + "/updates/windows/" + windowID, map[string]any{
			"name":   "Client B window renamed",
			"stepup": mintStepUp(StepUpActionMaintenanceWindowUpdate, map[string]any{"client_id": clientB.ID, "window_id": windowID, "name": "Client B window renamed"}),
		}},
		{http.MethodDelete, "/api/v1/clients/" + clientB.ID + "/updates/windows/" + windowID, map[string]any{
			"stepup": mintStepUp(StepUpActionMaintenanceWindowDelete, map[string]any{"client_id": clientB.ID, "window_id": windowID}),
		}},
		{http.MethodPost, "/api/v1/clients/" + clientB.ID + "/updates/install", map[string]any{
			"targets": []string{devB},
			"kb":      "KB5048685",
			"stepup":  mintStepUp(StepUpActionWindowsUpdateInstall, map[string]any{"client_id": clientB.ID, "device_id": devB, "kb": "KB5048685", "target_count": 1, "target_ids": []string{devB}}),
		}},
		{http.MethodPost, "/api/v1/clients/" + clientB.ID + "/updates/ring-assignments/recalculate", map[string]any{}},
	}
	for _, c := range crossTenant {
		rec := doReq(adminAck, adminAcsrf, c.method, c.path, c.body)
		assertIsolation(rec, c.method+" "+c.path)
	}
}
