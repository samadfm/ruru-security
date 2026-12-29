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

// TestMaintenanceWindowViewer403 verifies that a RoleViewer is rejected with
// HTTP 403 on maintenance window create, update and delete.
//
// requireWriteRole runs before step-up and before any store access, so the
// rejection is role driven. Each case mints a valid step-up proof first:
// without requireWriteRole the viewer would pass step-up and reach the store
// (create: 201, update/delete: 200 on a real window), so the test fails if
// the requireWriteRole gate is removed from any handler.
func TestMaintenanceWindowViewer403(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore, Now: clock})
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

	ownerKey := newAPITestKey(t, "mw-viewer-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCk, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	clientA, err := memStore.CreateClient(ctx, Client{Name: "Acme Ltd", Country: "NZ", ContactEmail: "it@acme.co.nz"})
	if err != nil {
		t.Fatal(err)
	}

	// Viewer with RoleViewer strictly on clientA. Keep the viewer's key so the
	// viewer can mint its own step-up proofs.
	viewerKey := newAPITestKey(t, "mw-viewer")
	tok, _, err := authSvc.CreateInvite(ctx, owner.ID, "viewer@ruru.local", auth.RoleViewer, []string{clientA.ID})
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	rID, rCh, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4210")
	if err != nil {
		t.Fatalf("BeginInviteAcceptance: %v", err)
	}
	viewer, err := authSvc.AcceptInvite(ctx, rID, tok, "viewer@ruru.local", "StrongInvitePass!1234", viewerKey.register(t, base64.RawURLEncoding.EncodeToString(rCh), rp))
	if err != nil {
		t.Fatalf("AcceptInvite: %v", err)
	}
	viewerCk, viewerSess, err := authSvc.RotateSession(ctx, viewer.ID, "", "", "127.0.0.1:4210", false)
	if err != nil {
		t.Fatalf("RotateSession: %v", err)
	}
	viewerCSRF := auth.CSRFTokenForSession(viewerSess)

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
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// mintStepUp begins step-up as the given session and signs the challenge
	// with key. The payload is the canonical step-up target fields.
	mintStepUp := func(ck, csrf string, key *apiTestKey, actionType string, payload map[string]any) *auth.ActionStepUpProof {
		t.Helper()
		rec := doReq(ck, csrf, http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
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
		return &auth.ActionStepUpProof{StepUpID: out.StepUpID, Assertion: key.assert(t, out.Challenge, rp)}
	}

	mwStepUpPayload := map[string]any{
		"client_id":        clientA.ID,
		"name":             "Viewer Window",
		"schedule_type":    "weekly",
		"window_start_utc": "02:00",
		"window_end_utc":   "06:00",
		"reboot_policy":    "if_required",
		"enabled":          false,
	}

	// Contrast: the owner (write role) can create a maintenance window.
	ownerCreateProof := mintStepUp(ownerCk, ownerCSRF, ownerKey, StepUpActionMaintenanceWindowCreate, mwStepUpPayload)
	ownerCreateBody := map[string]any{
		"name":             "Viewer Window",
		"schedule_type":    "weekly",
		"window_start_utc": "02:00",
		"window_end_utc":   "06:00",
		"reboot_policy":    "if_required",
		"enabled":          false,
		"stepup":           ownerCreateProof,
	}
	ownerCreateRec := doReq(ownerCk, ownerCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/updates/windows", ownerCreateBody)
	if ownerCreateRec.Code != http.StatusCreated {
		t.Fatalf("owner create maintenance window: expected 201, got %d: %s", ownerCreateRec.Code, ownerCreateRec.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(ownerCreateRec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	windowID := created.ID
	// The in memory test store does not assign ids, and the viewer is rejected
	// before any store access, so a fixed id is enough.
	if windowID == "" {
		windowID = "11111111-1111-4111-8111-111111111111"
	}

	// The viewer mints valid step-up proofs for each action. Step-up succeeds
	// because the payloads match the canonical targets the handlers build;
	// only requireWriteRole should reject the viewer.
	viewerCreateProof := mintStepUp(viewerCk, viewerCSRF, viewerKey, StepUpActionMaintenanceWindowCreate, mwStepUpPayload)
	viewerUpdateProof := mintStepUp(viewerCk, viewerCSRF, viewerKey, StepUpActionMaintenanceWindowUpdate, map[string]any{
		"client_id":        clientA.ID,
		"window_id":        windowID,
		"name":             "Viewer Window",
		"schedule_type":    "weekly",
		"window_start_utc": "02:00",
		"window_end_utc":   "06:00",
		"reboot_policy":    "if_required",
		"enabled":          false,
	})
	viewerDeleteProof := mintStepUp(viewerCk, viewerCSRF, viewerKey, StepUpActionMaintenanceWindowDelete, map[string]any{
		"client_id": clientA.ID,
		"window_id": windowID,
	})

	viewerWrites := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPost, "/api/v1/clients/" + clientA.ID + "/updates/windows", map[string]any{
			"name":             "Viewer Window",
			"schedule_type":    "weekly",
			"window_start_utc": "02:00",
			"window_end_utc":   "06:00",
			"reboot_policy":    "if_required",
			"enabled":          false,
			"stepup":           viewerCreateProof,
		}},
		{http.MethodPatch, "/api/v1/clients/" + clientA.ID + "/updates/windows/" + windowID, map[string]any{
			"stepup": viewerUpdateProof,
		}},
		{http.MethodDelete, "/api/v1/clients/" + clientA.ID + "/updates/windows/" + windowID, map[string]any{
			"stepup": viewerDeleteProof,
		}},
	}
	for _, w := range viewerWrites {
		rec := doReq(viewerCk, viewerCSRF, w.method, w.path, w.body)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer %s %s: expected 403, got %d: %s", w.method, w.path, rec.Code, rec.Body.String())
		}
	}
}
