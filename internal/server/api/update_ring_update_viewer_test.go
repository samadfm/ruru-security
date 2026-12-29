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

// TestUpdateRingUpdateViewer403 verifies that a viewer (RoleViewer) receives
// HTTP 403 when updating an update ring via PATCH
// /api/v1/clients/{clientID}/updates/rings/{ringID} (router.go:879).
//
// handleUpdateUpdateRing calls requireWriteRole before any step-up
// verification or store access. A viewer is never a write role, so
// CanWriteTenant is false and the handler returns 403.
//
// The viewer's request carries a valid passkey step-up proof, so if the
// requireWriteRole gate is removed the proof passes step-up and the request
// reaches MemStore.UpdateUpdateRing, which returns 200 instead of 403: the
// test fails when the fix is removed.
//
// Asserts the status code only, not the response message text.
func TestUpdateRingUpdateViewer403(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	memStore := NewMemStore()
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

	// Owner of the installation.
	ownerKey := newAPITestKey(t, "update-ring-update-viewer-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234",
		ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCk, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	clientA, err := memStore.CreateClient(ctx, Client{Name: "Client A", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}

	// Viewer on Client A.
	viewerKey := newAPITestKey(t, "update-ring-update-viewer")
	tok, _, err := authSvc.CreateInvite(ctx, owner.ID, "viewer@ruru.local", auth.RoleViewer, []string{clientA.ID})
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	chID, ch, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4200")
	if err != nil {
		t.Fatalf("BeginInviteAcceptance: %v", err)
	}
	viewer, err := authSvc.AcceptInvite(ctx, chID, tok, "viewer@ruru.local", "ViewerStrongPass!1234",
		viewerKey.register(t, base64.RawURLEncoding.EncodeToString(ch), rp))
	if err != nil {
		t.Fatalf("AcceptInvite: %v", err)
	}
	if r, ok := viewer.RoleForTenant(clientA.ID); !ok || r != auth.RoleViewer {
		t.Fatalf("viewer role on Client A = %v, want %v", r, auth.RoleViewer)
	}
	viewerCk, viewerSess, err := authSvc.RotateSession(ctx, viewer.ID, "", "", "127.0.0.1:4200", false)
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
		h.ServeHTTP(rec, req)
		return rec
	}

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
		"name":        "Viewer ring update",
		"description": "Viewer ring update description",
		"order_index": 0,
		"site_id":     "",
		"tags":        []string{},
		"device_ids":  []string{},
	}

	// Positive control: the owner (write role) creates an update ring with a
	// valid step-up proof, so the route works and the viewer rejection below
	// is role driven rather than a broken route.
	ownerProof := mintStepUp(ownerCk, ownerCSRF, ownerKey, StepUpActionUpdateRingCreate, ringFields)
	ownerBody := map[string]any{
		"name":        "Viewer ring update",
		"description": "Viewer ring update description",
		"order_index": 0,
		"site_id":     "",
		"tags":        []string{},
		"device_ids":  []string{},
		"stepup":      ownerProof,
	}
	ownerCreateRec := doReq(ownerCk, ownerCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/updates/rings", ownerBody)
	if ownerCreateRec.Code != http.StatusCreated {
		t.Fatalf("owner create update ring = %d, want 201: %s", ownerCreateRec.Code, ownerCreateRec.Body.String())
	}

	ringID, _ := newUUIDv4()

	updatePath := "/api/v1/clients/" + clientA.ID + "/updates/rings/" + ringID
	updatePayload := map[string]any{
		"client_id":   clientA.ID,
		"ring_id":     ringID,
		"name":        "Viewer ring updated",
		"description": "Viewer ring update description",
		"order_index": 1,
		"site_id":     "",
		"tags":        []string{},
		"device_ids":  []string{},
	}

	// The viewer's step-up proof is valid (step-up is not role gated), so the
	// 403 comes from requireWriteRole in handleUpdateUpdateRing only.
	viewerProof := mintStepUp(viewerCk, viewerCSRF, viewerKey, StepUpActionUpdateRingUpdate, updatePayload)

	// Viewer updating an update ring is rejected with 403. Status code only:
	// the response message is not asserted.
	if rec := doReq(viewerCk, viewerCSRF, http.MethodPatch, updatePath, map[string]any{
		"name":        "Viewer ring updated",
		"description": "Viewer ring update description",
		"order_index": 1,
		"site_id":     "",
		"tags":        []string{},
		"device_ids":  []string{},
		"stepup":      viewerProof,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer PATCH %s = %d, want 403", updatePath, rec.Code)
	}

	// Contrast: an owner with a valid step-up proof can update the ring,
	// proving the route works and that the viewer 403 is role driven.
	ownerProof2 := mintStepUp(ownerCk, ownerCSRF, ownerKey, StepUpActionUpdateRingUpdate, updatePayload)
	if rec := doReq(ownerCk, ownerCSRF, http.MethodPatch, updatePath, map[string]any{
		"name":        "Viewer ring updated",
		"description": "Viewer ring update description",
		"order_index": 1,
		"site_id":     "",
		"tags":        []string{},
		"device_ids":  []string{},
		"stepup":      ownerProof2,
	}); rec.Code != http.StatusOK {
		t.Fatalf("owner PATCH %s = %d, want 200", updatePath, rec.Code)
	}
}
