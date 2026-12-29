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

// TestUpdateRingViewer403 verifies that a RoleViewer is rejected with HTTP 403
// on update ring create, update and delete.
//
// requireWriteRole runs before step-up and before any store access in each
// handler, so the rejection is role driven. Each case mints a valid step-up
// proof first: without requireWriteRole the viewer would pass step-up and
// reach the store (create: 201, update/delete: 200 on the mem store), so the
// test fails if the requireWriteRole gate is removed from any handler.
func TestUpdateRingViewer403(t *testing.T) {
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

	ownerKey := newAPITestKey(t, "update-ring-viewer-owner")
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

	viewerKey := newAPITestKey(t, "update-ring-viewer")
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

	ringID, _ := newUUIDv4()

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

	ringFields := map[string]any{
		"client_id":   clientA.ID,
		"name":        "Viewer ring",
		"description": "Viewer ring description",
		"order_index": 0,
		"site_id":     "",
		"tags":        []string{},
		"device_ids":  []string{},
	}

	// Contrast: the owner (write role) can create an update ring with a valid
	// step-up proof.
	ownerCreateProof := mintStepUp(ownerCk, ownerCSRF, ownerKey, StepUpActionUpdateRingCreate, ringFields)
	ownerCreateBody := map[string]any{
		"name":        "Viewer ring",
		"description": "Viewer ring description",
		"order_index": 0,
		"site_id":     "",
		"tags":        []string{},
		"device_ids":  []string{},
		"stepup":      ownerCreateProof,
	}
	ownerCreateRec := doReq(ownerCk, ownerCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/updates/rings", ownerCreateBody)
	if ownerCreateRec.Code != http.StatusCreated {
		t.Fatalf("owner create update ring: expected 201, got %d: %s", ownerCreateRec.Code, ownerCreateRec.Body.String())
	}

	// The viewer mints valid step-up proofs for each action. Step-up succeeds
	// because the payloads match the canonical targets the handlers build;
	// only requireWriteRole should reject the viewer.
	viewerCreateProof := mintStepUp(viewerCk, viewerCSRF, viewerKey, StepUpActionUpdateRingCreate, ringFields)
	viewerUpdateProof := mintStepUp(viewerCk, viewerCSRF, viewerKey, StepUpActionUpdateRingUpdate, map[string]any{
		"client_id":   clientA.ID,
		"ring_id":     ringID,
		"name":        "Viewer ring renamed",
		"description": "Viewer ring description",
		"order_index": 1,
		"site_id":     "",
		"tags":        []string{},
		"device_ids":  []string{},
	})
	viewerDeleteProof := mintStepUp(viewerCk, viewerCSRF, viewerKey, StepUpActionUpdateRingDelete, map[string]any{
		"client_id": clientA.ID,
		"ring_id":   ringID,
	})

	viewerWrites := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPost, "/api/v1/clients/" + clientA.ID + "/updates/rings", map[string]any{
			"name":        "Viewer ring",
			"description": "Viewer ring description",
			"order_index": 0,
			"site_id":     "",
			"tags":        []string{},
			"device_ids":  []string{},
			"stepup":      viewerCreateProof,
		}},
		{http.MethodPatch, "/api/v1/clients/" + clientA.ID + "/updates/rings/" + ringID, map[string]any{
			"name":        "Viewer ring renamed",
			"description": "Viewer ring description",
			"order_index": 1,
			"site_id":     "",
			"tags":        []string{},
			"device_ids":  []string{},
			"stepup":      viewerUpdateProof,
		}},
		{http.MethodDelete, "/api/v1/clients/" + clientA.ID + "/updates/rings/" + ringID, map[string]any{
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
