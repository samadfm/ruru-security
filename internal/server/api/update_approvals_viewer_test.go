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

// TestUpdateApprovalsViewer403 verifies that a RoleViewer is rejected with HTTP
// 403 on PUT /api/v1/clients/{clientID}/updates/approvals (the patch approve
// route), router.go:876.
//
// requireWriteRole runs before step-up and before any store access in
// handleSetUpdateApproval, so the rejection is role driven. The viewer mints a
// valid step-up proof first: without requireWriteRole the viewer would pass
// step-up and reach the mem store (200), so the test fails if the
// requireWriteRole gate is removed from the handler.
func TestUpdateApprovalsViewer403(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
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

	ownerKey := newAPITestKey(t, "update-approvals-viewer-owner")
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

	clientA, err := memStore.CreateClient(ctx, Client{Name: "Acme Ltd"})
	if err != nil {
		t.Fatal(err)
	}

	viewerKey := newAPITestKey(t, "update-approvals-viewer")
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

	approvalPath := "/api/v1/clients/" + clientA.ID + "/updates/approvals"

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

	mintStepUp := func(ck, csrf string, key *apiTestKey, payload map[string]any) *auth.ActionStepUpProof {
		t.Helper()
		rec := doReq(ck, csrf, http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionUpdateApproval,
			"payload":     payload,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin: %d %s", rec.Code, rec.Body.String())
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

	stepUpPayload := map[string]any{
		"client_id": clientA.ID,
		"kb":        "KB5048685",
		"decision":  "approved",
	}

	// Contrast: the owner (write role) can set a patch approval with a valid
	// step-up proof, proving the route and session work.
	ownerProof := mintStepUp(ownerCk, ownerCSRF, ownerKey, stepUpPayload)
	ownerRec := doReq(ownerCk, ownerCSRF, http.MethodPut, approvalPath, map[string]any{
		"kb":       "KB5048685",
		"decision": "approved",
		"title":    "2026-12 Cumulative Security Update",
		"severity": "Critical",
		"stepup":   ownerProof,
	})
	if ownerRec.Code != http.StatusOK {
		t.Fatalf("owner PUT %s: expected 200, got %d: %s", approvalPath, ownerRec.Code, ownerRec.Body.String())
	}

	// The viewer mints a valid step-up proof (step-up succeeds because the
	// payload matches the canonical target); only requireWriteRole rejects it.
	viewerProof := mintStepUp(viewerCk, viewerCSRF, viewerKey, stepUpPayload)
	viewerRec := doReq(viewerCk, viewerCSRF, http.MethodPut, approvalPath, map[string]any{
		"kb":       "KB5048685",
		"decision": "approved",
		"title":    "2026-12 Cumulative Security Update",
		"severity": "Critical",
		"stepup":   viewerProof,
	})
	if viewerRec.Code != http.StatusForbidden {
		t.Fatalf("viewer PUT %s: expected 403, got %d: %s", approvalPath, viewerRec.Code, viewerRec.Body.String())
	}
}
