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

// TestUpdateRingCreateViewer403 verifies that a viewer (RoleViewer) receives
// HTTP 403 when creating an update ring, even with a valid passkey step-up
// proof. requireWriteRole in handleCreateUpdateRing rejects the viewer before
// any step-up verification or store access, so the rejection is role driven.
// The test asserts the status code only, never the message text.
//
// The viewer mints a valid step-up proof first: without requireWriteRole the
// viewer would pass step-up and reach the store (create returns 201 on the
// mem store), so this test fails if the requireWriteRole gate is removed from
// handleCreateUpdateRing.
func TestUpdateRingCreateViewer403(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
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
	ownerKey := newAPITestKey(t, "update-ring-create-viewer-owner")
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
	viewerKey := newAPITestKey(t, "update-ring-create-viewer")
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

	mintStepUp := func(ck, csrf string, key *apiTestKey, payload map[string]any) *auth.ActionStepUpProof {
		t.Helper()
		rec := doReq(ck, csrf, http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionUpdateRingCreate,
			"payload":     payload,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin update.ring.create: %d %s", rec.Code, rec.Body.String())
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

	// Positive control: the owner (write role) can create an update ring with a
	// valid step-up proof, so the route itself works and the viewer rejection
	// below is role driven rather than a broken route.
	ownerProof := mintStepUp(ownerCk, ownerCSRF, ownerKey, ringFields)
	ownerBody := map[string]any{
		"name":        "Viewer ring",
		"description": "Viewer ring description",
		"order_index": 0,
		"site_id":     "",
		"tags":        []string{},
		"device_ids":  []string{},
		"stepup":      ownerProof,
	}
	if rec := doReq(ownerCk, ownerCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/updates/rings", ownerBody); rec.Code != http.StatusCreated {
		t.Fatalf("owner create update ring = %d, want 201: %s", rec.Code, rec.Body.String())
	}

	// The viewer's step-up proof is valid (step-up is not role gated), so the
	// 403 comes from requireWriteRole in handleCreateUpdateRing only.
	viewerProof := mintStepUp(viewerCk, viewerCSRF, viewerKey, ringFields)
	viewerBody := map[string]any{
		"name":        "Viewer ring",
		"description": "Viewer ring description",
		"order_index": 0,
		"site_id":     "",
		"tags":        []string{},
		"device_ids":  []string{},
		"stepup":      viewerProof,
	}
	if rec := doReq(viewerCk, viewerCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/updates/rings", viewerBody); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer create update ring = %d, want 403: %s", rec.Code, rec.Body.String())
	}
}
