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

// TestPolicyTemplateApplyViewer403 verifies that a viewer role receives HTTP
// 403 when applying a policy template to a device via PUT
// /api/v1/clients/{clientID}/devices/{deviceID}/policy-override (router.go:1024).
//
// handleSetDevicePolicyOverride calls requireWriteRole before any step-up
// verification or store access. A viewer is never a write role, so
// CanWriteTenant is false and the handler returns 403.
//
// The viewer's request carries a valid passkey step-up proof, so if the
// requireWriteRole gate is removed the proof passes step-up and the request
// reaches the store and returns 200 instead of 403: the test fails when the
// fix is removed.
//
// Asserts the status code only, not the response message text.
func TestPolicyTemplateApplyViewer403(t *testing.T) {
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

	ownerKey := newAPITestKey(t, "policy-apply-403-owner")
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
	devID, _ := newUUIDv4()
	if err := memStore.UpsertDevice(ctx, Device{
		ID:       devID,
		TenantID: clientA.ID,
		Hostname: "ACME-PC01",
		OSName:   "Windows 11 Pro",
		Status:   "active",
		LastSeen: now,
	}); err != nil {
		t.Fatal(err)
	}
	templateID, _ := newUUIDv4()
	template := PolicyTemplate{
		ID:          templateID,
		Name:        "Test Template",
		Description: "Test template for device override",
		IsBuiltin:   false,
		CreatedBy:   owner.ID,
		CreatedAt:   now,
		UpdatedAt:   now,
		Version:     1,
		Settings:    json.RawMessage(`{}`),
	}
	if _, err := memStore.CreatePolicyTemplate(ctx, template, json.RawMessage(`{}`), owner.ID); err != nil {
		t.Fatal(err)
	}

	viewerKey := newAPITestKey(t, "policy-apply-403-viewer")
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

	mintStepUp := func(ck, csrf string, key *apiTestKey, actionType string, payload map[string]any) *auth.ActionStepUpProof {
		t.Helper()
		rec := doReq(ck, csrf, http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": actionType,
			"payload":     payload,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin(%s): %d %s", actionType, rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: key.assert(t, out.Challenge, rp),
		}
	}

	policyPath := "/api/v1/clients/" + clientA.ID + "/devices/" + devID + "/policy-override"
	setPayload := map[string]any{
		"client_id":        clientA.ID,
		"device_id":        devID,
		"template_id":      templateID,
		"template_version": int64(1),
	}

	// The viewer's request carries a valid step-up proof, so the only check
	// standing between the viewer and the store is requireWriteRole.
	viewerSetProof := mintStepUp(viewerCk, viewerCSRF, viewerKey, StepUpActionPolicyOverrideSet, setPayload)

	// Viewer applying a policy to a device is rejected with 403. Status code
	// only: the response message is not asserted.
	rec := doReq(viewerCk, viewerCSRF, http.MethodPut, policyPath, map[string]any{
		"template_id":      templateID,
		"template_version": int64(1),
		"stepup":           viewerSetProof,
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer PUT %s: expected 403, got %d", policyPath, rec.Code)
	}

	// Contrast: an owner with a valid step-up proof can apply the policy,
	// proving the route works and that the viewer 403 is role driven.
	ownerSetProof := mintStepUp(ownerCk, ownerCSRF, ownerKey, StepUpActionPolicyOverrideSet, setPayload)
	ownerRec := doReq(ownerCk, ownerCSRF, http.MethodPut, policyPath, map[string]any{
		"template_id":      templateID,
		"template_version": int64(1),
		"stepup":           ownerSetProof,
	})
	if ownerRec.Code != http.StatusOK {
		t.Fatalf("owner PUT %s: expected 200, got %d", policyPath, ownerRec.Code)
	}
}
