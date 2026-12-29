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

// TestRingRolloutViewer403 verifies that a RoleViewer is rejected with HTTP 403
// on the mutating update approval and rollout pause routes.
//
// Both routes are mounted behind withSession and withClient, and each handler
// calls requireWriteRole before step-up and before any store access, so the
// rejection is role driven. The viewer mints a valid step-up proof for the
// approval route: without requireWriteRole the viewer would pass step-up and
// reach the store (200 on the mem store), so the test fails if the
// requireWriteRole gate is removed from either handler.
//
// Note: update ring create/update/delete viewer rejections are covered by
// TestUpdateRingViewer403; this test covers the update approval and rollout
// pause mutating routes.
func TestRingRolloutViewer403(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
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

	ownerKey := newAPITestKey(t, "ring-rollout-viewer-owner")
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

	clientA, err := memStore.CreateClient(ctx, Client{Name: "Acme Ltd", Country: "NZ", ContactEmail: "it@acme.co.nz"})
	if err != nil {
		t.Fatal(err)
	}

	viewerKey := newAPITestKey(t, "ring-rollout-viewer")
	tok, _, err := authSvc.CreateInvite(ctx, owner.ID, "viewer@ruru.local", auth.RoleViewer, []string{clientA.ID})
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	rID, rCh, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4210")
	if err != nil {
		t.Fatalf("BeginInviteAcceptance: %v", err)
	}
	viewer, err := authSvc.AcceptInvite(ctx, rID, tok, "viewer@ruru.local", "StrongInvitePass!1234",
		viewerKey.register(t, base64.RawURLEncoding.EncodeToString(rCh), rp))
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

	// The viewer mints a valid step-up proof for the update approval action.
	// The payload matches the canonical target the handler builds, so step-up
	// succeeds; only requireWriteRole should reject the viewer.
	viewerApprovalProof := mintStepUp(viewerCk, viewerCSRF, viewerKey, StepUpActionUpdateApproval, map[string]any{
		"client_id": clientA.ID,
		"kb":        "KB5048685",
		"decision":  "approved",
	})

	// Positive control: the owner (write role) can set an update approval with a
	// valid step-up proof, proving the session, the client scope and the route
	// work, so the 403s below come from requireWriteRole, not a broken route.
	ownerApprovalProof := mintStepUp(ownerCk, ownerCSRF, ownerKey, StepUpActionUpdateApproval, map[string]any{
		"client_id": clientA.ID,
		"kb":        "KB5048685",
		"decision":  "approved",
	})
	ownerApprovalBody := map[string]any{
		"kb":       "KB5048685",
		"title":    "Security update",
		"severity": "Critical",
		"decision": "approved",
		"stepup":   ownerApprovalProof,
	}
	ownerApprovalRec := doReq(ownerCk, ownerCSRF, http.MethodPut,
		"/api/v1/clients/"+clientA.ID+"/updates/approvals", ownerApprovalBody)
	if ownerApprovalRec.Code != http.StatusOK {
		t.Fatalf("owner set update approval: expected 200, got %d: %s", ownerApprovalRec.Code, ownerApprovalRec.Body.String())
	}

	// Positive control: the owner can pause the rollout.
	ownerRolloutRec := doReq(ownerCk, ownerCSRF, http.MethodPut,
		"/api/v1/clients/"+clientA.ID+"/rollout", map[string]any{"mode": RolloutModePaused})
	if ownerRolloutRec.Code != http.StatusOK {
		t.Fatalf("owner pause rollout: expected 200, got %d: %s", ownerRolloutRec.Code, ownerRolloutRec.Body.String())
	}

	// The viewer's write requests are rejected with 403 by requireWriteRole,
	// before step-up (approvals) or the store (rollout).
	viewerWrites := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPut, "/api/v1/clients/" + clientA.ID + "/updates/approvals", map[string]any{
			"kb":       "KB5048685",
			"decision": "approved",
			"stepup":   viewerApprovalProof,
		}},
		{http.MethodPut, "/api/v1/clients/" + clientA.ID + "/rollout", map[string]any{
			"mode": RolloutModePaused,
		}},
	}
	for _, w := range viewerWrites {
		rec := doReq(viewerCk, viewerCSRF, w.method, w.path, w.body)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer %s %s: expected 403, got %d: %s", w.method, w.path, rec.Code, rec.Body.String())
		}
	}
}
