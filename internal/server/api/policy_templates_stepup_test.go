// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

// TestPolicyAssignStepUpSignedCommandAndAudit verifies that client policy assignment
// requires step-up, creates signed commands for all active devices, and writes audit entries.
func TestPolicyAssignStepUpSignedCommandAndAudit(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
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

	ownerKey := newAPITestKey(t, "policy-assign-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}

	clientA, err := memStore.CreateClient(ctx, Client{Name: "Acme Ltd", Country: "NZ", ContactEmail: "it@acme.co.nz"})
	if err != nil {
		t.Fatal(err)
	}
	devID1, _ := newUUIDv4()
	devID2, _ := newUUIDv4()
	for _, devID := range []string{devID1, devID2} {
		if err := memStore.UpsertDevice(ctx, Device{
			ID:       devID,
			TenantID: clientA.ID,
			Hostname: "ACME-PC",
			OSName:   "Windows 11 Pro",
			Status:   "active",
			LastSeen: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Add an inactive device (should not be targeted)
	devIDInactive, _ := newUUIDv4()
	if err := memStore.UpsertDevice(ctx, Device{
		ID:       devIDInactive,
		TenantID: clientA.ID,
		Hostname: "ACME-INACTIVE",
		OSName:   "Windows 11 Pro",
		Status:   "inactive",
		LastSeen: now,
	}); err != nil {
		t.Fatal(err)
	}

	// Create a custom template (not builtin)
	templateID, _ := newUUIDv4()
	template := PolicyTemplate{
		ID:          templateID,
		Name:        "Test Template",
		Description: "Test template for assignment",
		IsBuiltin:   false,
		CreatedBy:   owner.ID,
		CreatedAt:   now,
		UpdatedAt:   now,
		Version:     1,
		Settings:    json.RawMessage(`{}`),
	}
	_, err = memStore.CreatePolicyTemplate(ctx, template, json.RawMessage(`{}`), owner.ID)
	if err != nil {
		t.Fatal(err)
	}

	ownerCookie, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	doReq := func(method, path string, body any, ck, csrf string) *httptest.ResponseRecorder {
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

	// Compute expected device IDs SHA-256 (only active devices, sorted)
	activeDeviceIDs := []string{devID1, devID2}
	sort.Strings(activeDeviceIDs)
	deviceIDsJSON, _ := json.Marshal(activeDeviceIDs)
	hash := sha256.Sum256(deviceIDsJSON)
	expectedDeviceIDsSHA256 := hex.EncodeToString(hash[:])

	mintPolicyAssignStepUp := func(cid, tid string, tver int64, deviceIDsSHA256 string) *auth.ActionStepUpProof {
		t.Helper()
		payload := map[string]any{
			"client_id":         cid,
			"template_id":       tid,
			"template_version":  tver,
			"device_ids_sha256": deviceIDsSHA256,
		}
		rec := doReq(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionPolicyAssign,
			"payload":     payload,
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin: %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: ownerKey.assert(t, out.Challenge, rp),
		}
	}

	// 1. Without step-up proof -> 403
	noStepUpRec := doReq(http.MethodPut, "/api/v1/clients/"+clientA.ID+"/policy-assignment", map[string]any{
		"template_id":      templateID,
		"template_version": 1,
	}, ownerCookie, ownerCSRF)
	if noStepUpRec.Code != http.StatusForbidden {
		t.Fatalf("missing step-up = %d, want 403", noStepUpRec.Code)
	}
	var noStepUpResp map[string]string
	_ = json.Unmarshal(noStepUpRec.Body.Bytes(), &noStepUpResp)
	if noStepUpResp["error"] != "step_up_required" || noStepUpResp["action_type"] != StepUpActionPolicyAssign {
		t.Fatalf("unexpected step-up error response: %+v", noStepUpResp)
	}

	// 2. Valid step-up creates assignment and signed commands for all active devices
	okProof := mintPolicyAssignStepUp(clientA.ID, templateID, 1, expectedDeviceIDsSHA256)
	assignRec := doReq(http.MethodPut, "/api/v1/clients/"+clientA.ID+"/policy-assignment", map[string]any{
		"template_id":      templateID,
		"template_version": 1,
		"stepup":           okProof,
	}, ownerCookie, ownerCSRF)
	if assignRec.Code != http.StatusOK {
		t.Fatalf("assign policy = %d: %s", assignRec.Code, assignRec.Body.String())
	}

	var assignResp struct {
		Assignment         ClientPolicyAssignment  `json:"assignment"`
		PolicyApplyCommand *PolicyApplyCommandInfo `json:"policy_apply_command,omitempty"`
	}
	if err := json.Unmarshal(assignRec.Body.Bytes(), &assignResp); err != nil {
		t.Fatal(err)
	}

	// Verify assignment
	if assignResp.Assignment.ClientID != clientA.ID {
		t.Fatalf("assignment client_id mismatch: got %s want %s", assignResp.Assignment.ClientID, clientA.ID)
	}
	if assignResp.Assignment.TemplateID != templateID {
		t.Fatalf("assignment template_id mismatch: got %s want %s", assignResp.Assignment.TemplateID, templateID)
	}
	if assignResp.Assignment.TemplateVersion != 1 {
		t.Fatalf("assignment template_version mismatch: got %d want 1", assignResp.Assignment.TemplateVersion)
	}

	// Verify command envelope
	cmdInfo := assignResp.PolicyApplyCommand
	if cmdInfo == nil {
		t.Fatal("policy_apply_command is nil")
	}
	if cmdInfo.CommandID == "" {
		t.Fatal("command_id is empty")
	}
	if cmdInfo.CanonicalPayload == "" {
		t.Fatal("canonical_payload is empty")
	}
	if cmdInfo.ChallengeB64URL == "" {
		t.Fatal("challenge_b64url is empty")
	}

	// Verify command envelope targets match active devices only
	var env signedcmd.Envelope
	if err := json.Unmarshal([]byte(cmdInfo.CanonicalPayload), &env); err != nil {
		t.Fatalf("envelope unmarshal: %v", err)
	}
	if env.Action != signedcmd.ActionPolicyApply {
		t.Fatalf("action mismatch: got %s want %s", env.Action, signedcmd.ActionPolicyApply)
	}
	if len(env.Targets) != 2 {
		t.Fatalf("targets count mismatch: got %d want 2", len(env.Targets))
	}
	sort.Strings(env.Targets)
	expectedTargets := []string{devID1, devID2}
	sort.Strings(expectedTargets)
	if env.Targets[0] != expectedTargets[0] || env.Targets[1] != expectedTargets[1] {
		t.Fatalf("targets mismatch: got %v want %v", env.Targets, expectedTargets)
	}
	if env.ClientID != clientA.ID {
		t.Fatalf("envelope client_id mismatch: got %s want %s", env.ClientID, clientA.ID)
	}
	if env.PolicyVersion != 1 {
		t.Fatalf("policy_version mismatch: got %d want 1", env.PolicyVersion)
	}

	// Verify audit entries
	audits, _ := memStore.ListAudit(ctx, AuditQuery{ClientID: clientA.ID, Limit: 50})
	foundAssigned := false
	foundCommandCreated := false
	for _, a := range audits {
		if a.Action == "client.policy_assigned" && a.Target == templateID {
			foundAssigned = true
			if a.Details["template_version"] != "1" {
				t.Fatalf("audit template_version = %s, want 1", a.Details["template_version"])
			}
		}
		if a.Action == "policy.apply.command_created" && a.Target == cmdInfo.CommandID {
			foundCommandCreated = true
			if a.Details["command_action"] != signedcmd.ActionPolicyApply {
				t.Fatalf("audit command_action = %s, want %s", a.Details["command_action"], signedcmd.ActionPolicyApply)
			}
			if a.Details["template_id"] != templateID {
				t.Fatalf("audit template_id = %s, want %s", a.Details["template_id"], templateID)
			}
			if a.Details["template_version"] != "1" {
				t.Fatalf("audit template_version = %s, want 1", a.Details["template_version"])
			}
			if a.Details["target_count"] != "2" {
				t.Fatalf("audit target_count = %s, want 2", a.Details["target_count"])
			}
		}
	}
	if !foundAssigned {
		t.Fatal("audit entry client.policy_assigned not found")
	}
	if !foundCommandCreated {
		t.Fatal("audit entry policy.apply.command_created not found")
	}

	// Verify exactly one command was created
	cmds, _ := memStore.ListSignedCommands(ctx, clientA.ID, 10)
	if len(cmds) != 1 {
		t.Fatalf("expected exactly 1 command, got %d", len(cmds))
	}
	if cmds[0].CommandID != cmdInfo.CommandID {
		t.Fatalf("command ID mismatch in list")
	}
}

// TestPolicyAssignStepUpDeviceIDBinding verifies that step-up binds exact device IDs via SHA-256.
func TestPolicyAssignStepUpDeviceIDBinding(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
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

	ownerKey := newAPITestKey(t, "policy-assign-binding")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}

	clientA, err := memStore.CreateClient(ctx, Client{Name: "Acme Ltd", Country: "NZ", ContactEmail: "it@acme.co.nz"})
	if err != nil {
		t.Fatal(err)
	}
	devID1, _ := newUUIDv4()
	devID2, _ := newUUIDv4()
	devID3, _ := newUUIDv4()
	for _, devID := range []string{devID1, devID2, devID3} {
		if err := memStore.UpsertDevice(ctx, Device{
			ID:       devID,
			TenantID: clientA.ID,
			Hostname: "ACME-PC",
			OSName:   "Windows 11 Pro",
			Status:   "active",
			LastSeen: now,
		}); err != nil {
			t.Fatal(err)
		}
	}

	templateID, _ := newUUIDv4()
	template := PolicyTemplate{
		ID:          templateID,
		Name:        "Test Template",
		Description: "Test template for assignment",
		IsBuiltin:   false,
		CreatedBy:   owner.ID,
		CreatedAt:   now,
		UpdatedAt:   now,
		Version:     1,
		Settings:    json.RawMessage(`{}`),
	}
	_, err = memStore.CreatePolicyTemplate(ctx, template, json.RawMessage(`{}`), owner.ID)
	if err != nil {
		t.Fatal(err)
	}

	ownerCookie, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	doReq := func(method, path string, body any, ck, csrf string) *httptest.ResponseRecorder {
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

	// Compute SHA-256 for all three active devices (what the server will compute)
	allActiveIDs := []string{devID1, devID2, devID3}
	sort.Strings(allActiveIDs)
	allActiveJSON, _ := json.Marshal(allActiveIDs)
	allActiveHash := sha256.Sum256(allActiveJSON)
	allActiveSHA256 := hex.EncodeToString(allActiveHash[:])

	// Compute SHA-256 for only devID1, devID2 (different set)
	subsetIDs := []string{devID1, devID2}
	sort.Strings(subsetIDs)
	subsetJSON, _ := json.Marshal(subsetIDs)
	subsetHash := sha256.Sum256(subsetJSON)
	subsetSHA256 := hex.EncodeToString(subsetHash[:])

	mintStepUpWithSHA256 := func(cid, tid string, tver int64, sha256 string) *auth.ActionStepUpProof {
		t.Helper()
		payload := map[string]any{
			"client_id":         cid,
			"template_id":       tid,
			"template_version":  tver,
			"device_ids_sha256": sha256,
		}
		rec := doReq(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionPolicyAssign,
			"payload":     payload,
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin: %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: ownerKey.assert(t, out.Challenge, rp),
		}
	}

	t.Run("different device set rejected", func(t *testing.T) {
		// Approve for subset of devices
		proof := mintStepUpWithSHA256(clientA.ID, templateID, 1, subsetSHA256)
		// Server computes hash for all three active devices -> mismatch
		rec := doReq(http.MethodPut, "/api/v1/clients/"+clientA.ID+"/policy-assignment", map[string]any{
			"template_id":      templateID,
			"template_version": 1,
			"stepup":           proof,
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("different device set = %d, want 403", rec.Code)
		}
		var resp map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if resp["error"] != "step_up_verification_failed" {
			t.Fatalf("expected step_up_verification_failed, got %v", resp)
		}
	})

	t.Run("correct device set accepted", func(t *testing.T) {
		// Approve for all active devices (what server computes)
		proof := mintStepUpWithSHA256(clientA.ID, templateID, 1, allActiveSHA256)
		rec := doReq(http.MethodPut, "/api/v1/clients/"+clientA.ID+"/policy-assignment", map[string]any{
			"template_id":      templateID,
			"template_version": 1,
			"stepup":           proof,
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusOK {
			t.Fatalf("correct device set = %d: %s", rec.Code, rec.Body.String())
		}
	})
}

// TestPolicyOverrideSetStepUp verifies device policy override set requires step-up.
func TestPolicyOverrideSetStepUp(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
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

	ownerKey := newAPITestKey(t, "policy-override-set-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}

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
		Description: "Test template for override",
		IsBuiltin:   false,
		CreatedBy:   owner.ID,
		CreatedAt:   now,
		UpdatedAt:   now,
		Version:     1,
		Settings:    json.RawMessage(`{}`),
	}
	_, err = memStore.CreatePolicyTemplate(ctx, template, json.RawMessage(`{}`), owner.ID)
	if err != nil {
		t.Fatal(err)
	}

	ownerCookie, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	doReq := func(method, path string, body any, ck, csrf string) *httptest.ResponseRecorder {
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

	mintOverrideSetStepUp := func(cid, did, tid string, tver int64) *auth.ActionStepUpProof {
		t.Helper()
		payload := map[string]any{
			"client_id":        cid,
			"device_id":        did,
			"template_id":      tid,
			"template_version": tver,
		}
		rec := doReq(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionPolicyOverrideSet,
			"payload":     payload,
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin: %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: ownerKey.assert(t, out.Challenge, rp),
		}
	}

	// 1. Without step-up proof -> 403
	noStepUpRec := doReq(http.MethodPut, "/api/v1/clients/"+clientA.ID+"/devices/"+devID+"/policy-override", map[string]any{
		"template_id":      templateID,
		"template_version": 1,
	}, ownerCookie, ownerCSRF)
	if noStepUpRec.Code != http.StatusForbidden {
		t.Fatalf("missing step-up = %d, want 403", noStepUpRec.Code)
	}
	var noStepUpResp map[string]string
	_ = json.Unmarshal(noStepUpRec.Body.Bytes(), &noStepUpResp)
	if noStepUpResp["error"] != "step_up_required" || noStepUpResp["action_type"] != StepUpActionPolicyOverrideSet {
		t.Fatalf("unexpected step-up error response: %+v", noStepUpResp)
	}

	// 2. Valid step-up creates override and signed command for the device
	okProof := mintOverrideSetStepUp(clientA.ID, devID, templateID, 1)
	overrideRec := doReq(http.MethodPut, "/api/v1/clients/"+clientA.ID+"/devices/"+devID+"/policy-override", map[string]any{
		"template_id":      templateID,
		"template_version": 1,
		"stepup":           okProof,
	}, ownerCookie, ownerCSRF)
	if overrideRec.Code != http.StatusOK {
		t.Fatalf("set device policy override = %d: %s", overrideRec.Code, overrideRec.Body.String())
	}

	var overrideResp struct {
		Override           DevicePolicyOverride    `json:"override"`
		PolicyApplyCommand *PolicyApplyCommandInfo `json:"policy_apply_command,omitempty"`
	}
	if err := json.Unmarshal(overrideRec.Body.Bytes(), &overrideResp); err != nil {
		t.Fatal(err)
	}

	// Verify override
	if overrideResp.Override.DeviceID != devID {
		t.Fatalf("override device_id mismatch: got %s want %s", overrideResp.Override.DeviceID, devID)
	}
	if overrideResp.Override.TemplateID != templateID {
		t.Fatalf("override template_id mismatch: got %s want %s", overrideResp.Override.TemplateID, templateID)
	}
	if overrideResp.Override.TemplateVersion != 1 {
		t.Fatalf("override template_version mismatch: got %d want 1", overrideResp.Override.TemplateVersion)
	}

	// Verify command envelope
	cmdInfo := overrideResp.PolicyApplyCommand
	if cmdInfo == nil {
		t.Fatal("policy_apply_command is nil")
	}
	var env signedcmd.Envelope
	if err := json.Unmarshal([]byte(cmdInfo.CanonicalPayload), &env); err != nil {
		t.Fatalf("envelope unmarshal: %v", err)
	}
	if env.Action != signedcmd.ActionPolicyApply {
		t.Fatalf("action mismatch: got %s want %s", env.Action, signedcmd.ActionPolicyApply)
	}
	if len(env.Targets) != 1 || env.Targets[0] != devID {
		t.Fatalf("targets mismatch: got %v want [%s]", env.Targets, devID)
	}
	if env.ClientID != clientA.ID {
		t.Fatalf("envelope client_id mismatch: got %s want %s", env.ClientID, clientA.ID)
	}
	if env.PolicyVersion != 1 {
		t.Fatalf("policy_version mismatch: got %d want 1", env.PolicyVersion)
	}

	// Verify audit entries
	audits, _ := memStore.ListAudit(ctx, AuditQuery{ClientID: clientA.ID, Limit: 50})
	foundOverridden := false
	foundCommandCreated := false
	for _, a := range audits {
		if a.Action == "device.policy_overridden" && a.Target == devID {
			foundOverridden = true
			if a.Details["template_id"] != templateID {
				t.Fatalf("audit template_id = %s, want %s", a.Details["template_id"], templateID)
			}
			if a.Details["template_version"] != "1" {
				t.Fatalf("audit template_version = %s, want 1", a.Details["template_version"])
			}
		}
		if a.Action == "policy.apply.command_created" && a.Target == cmdInfo.CommandID {
			foundCommandCreated = true
			if a.Details["command_action"] != signedcmd.ActionPolicyApply {
				t.Fatalf("audit command_action = %s, want %s", a.Details["command_action"], signedcmd.ActionPolicyApply)
			}
			if a.Details["device_id"] != devID {
				t.Fatalf("audit device_id = %s, want %s", a.Details["device_id"], devID)
			}
		}
	}
	if !foundOverridden {
		t.Fatal("audit entry device.policy_overridden not found")
	}
	if !foundCommandCreated {
		t.Fatal("audit entry policy.apply.command_created not found")
	}
}

// TestPolicyOverrideSetStepUpDeviceIDBinding verifies step-up binds exact device ID.
func TestPolicyOverrideSetStepUpDeviceIDBinding(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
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

	ownerKey := newAPITestKey(t, "policy-override-set-binding")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}

	clientA, err := memStore.CreateClient(ctx, Client{Name: "Acme Ltd", Country: "NZ", ContactEmail: "it@acme.co.nz"})
	if err != nil {
		t.Fatal(err)
	}
	devID1, _ := newUUIDv4()
	devID2, _ := newUUIDv4()
	for _, devID := range []string{devID1, devID2} {
		if err := memStore.UpsertDevice(ctx, Device{
			ID:       devID,
			TenantID: clientA.ID,
			Hostname: "ACME-PC",
			OSName:   "Windows 11 Pro",
			Status:   "active",
			LastSeen: now,
		}); err != nil {
			t.Fatal(err)
		}
	}

	templateID, _ := newUUIDv4()
	template := PolicyTemplate{
		ID:          templateID,
		Name:        "Test Template",
		Description: "Test template for override",
		IsBuiltin:   false,
		CreatedBy:   owner.ID,
		CreatedAt:   now,
		UpdatedAt:   now,
		Version:     1,
		Settings:    json.RawMessage(`{}`),
	}
	_, err = memStore.CreatePolicyTemplate(ctx, template, json.RawMessage(`{}`), owner.ID)
	if err != nil {
		t.Fatal(err)
	}

	ownerCookie, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	doReq := func(method, path string, body any, ck, csrf string) *httptest.ResponseRecorder {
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

	mintOverrideSetStepUp := func(cid, did, tid string, tver int64) *auth.ActionStepUpProof {
		t.Helper()
		payload := map[string]any{
			"client_id":        cid,
			"device_id":        did,
			"template_id":      tid,
			"template_version": tver,
		}
		rec := doReq(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionPolicyOverrideSet,
			"payload":     payload,
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin: %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: ownerKey.assert(t, out.Challenge, rp),
		}
	}

	t.Run("different device rejected", func(t *testing.T) {
		// Approve for devID1
		proof := mintOverrideSetStepUp(clientA.ID, devID1, templateID, 1)
		// Try to execute for devID2
		rec := doReq(http.MethodPut, "/api/v1/clients/"+clientA.ID+"/devices/"+devID2+"/policy-override", map[string]any{
			"template_id":      templateID,
			"template_version": 1,
			"stepup":           proof,
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("different device = %d, want 403", rec.Code)
		}
		var resp map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if resp["error"] != "step_up_verification_failed" {
			t.Fatalf("expected step_up_verification_failed, got %v", resp)
		}
	})
}

// TestPolicyOverrideDeleteStepUp verifies device policy override delete requires step-up.
func TestPolicyOverrideDeleteStepUp(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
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

	ownerKey := newAPITestKey(t, "policy-override-delete-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}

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

	// First set an override to delete
	templateID, _ := newUUIDv4()
	template := PolicyTemplate{
		ID:          templateID,
		Name:        "Test Template",
		Description: "Test template for override",
		IsBuiltin:   false,
		CreatedBy:   owner.ID,
		CreatedAt:   now,
		UpdatedAt:   now,
		Version:     1,
		Settings:    json.RawMessage(`{}`),
	}
	_, err = memStore.CreatePolicyTemplate(ctx, template, json.RawMessage(`{}`), owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := memStore.SetDevicePolicyOverride(ctx, devID, templateID, 1, owner.ID); err != nil {
		t.Fatal(err)
	}

	ownerCookie, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	doReq := func(method, path string, body any, ck, csrf string) *httptest.ResponseRecorder {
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

	mintOverrideDeleteStepUp := func(cid, did string) *auth.ActionStepUpProof {
		t.Helper()
		payload := map[string]any{
			"client_id": cid,
			"device_id": did,
		}
		rec := doReq(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionPolicyOverrideDelete,
			"payload":     payload,
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin: %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: ownerKey.assert(t, out.Challenge, rp),
		}
	}

	// 1. Without step-up proof -> 403
	noStepUpRec := doReq(http.MethodDelete, "/api/v1/clients/"+clientA.ID+"/devices/"+devID+"/policy-override", map[string]any{}, ownerCookie, ownerCSRF)
	if noStepUpRec.Code != http.StatusForbidden {
		t.Fatalf("missing step-up = %d, want 403", noStepUpRec.Code)
	}
	var noStepUpResp map[string]string
	_ = json.Unmarshal(noStepUpRec.Body.Bytes(), &noStepUpResp)
	if noStepUpResp["error"] != "step_up_required" || noStepUpResp["action_type"] != StepUpActionPolicyOverrideDelete {
		t.Fatalf("unexpected step-up error response: %+v", noStepUpResp)
	}

	// 2. Valid step-up deletes override
	okProof := mintOverrideDeleteStepUp(clientA.ID, devID)
	deleteRec := doReq(http.MethodDelete, "/api/v1/clients/"+clientA.ID+"/devices/"+devID+"/policy-override", map[string]any{
		"stepup": okProof,
	}, ownerCookie, ownerCSRF)
	if deleteRec.Code != http.StatusOK {
		t.Fatalf("delete device policy override = %d: %s", deleteRec.Code, deleteRec.Body.String())
	}

	var deleteResp map[string]bool
	_ = json.Unmarshal(deleteRec.Body.Bytes(), &deleteResp)
	if !deleteResp["ok"] {
		t.Fatal("delete response ok != true")
	}

	// Verify override is deleted
	_, err = memStore.GetDevicePolicyOverride(ctx, devID)
	if err == nil {
		t.Fatal("override should be deleted")
	}

	// Verify audit entry
	audits, _ := memStore.ListAudit(ctx, AuditQuery{ClientID: clientA.ID, Limit: 50})
	foundRemoved := false
	for _, a := range audits {
		if a.Action == "device.policy_override_removed" && a.Target == devID {
			foundRemoved = true
			break
		}
	}
	if !foundRemoved {
		t.Fatal("audit entry device.policy_override_removed not found")
	}
}

// TestPolicyOverrideDeleteStepUpDeviceIDBinding verifies step-up binds exact device ID.
func TestPolicyOverrideDeleteStepUpDeviceIDBinding(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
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

	ownerKey := newAPITestKey(t, "policy-override-delete-binding")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}

	clientA, err := memStore.CreateClient(ctx, Client{Name: "Acme Ltd", Country: "NZ", ContactEmail: "it@acme.co.nz"})
	if err != nil {
		t.Fatal(err)
	}
	devID1, _ := newUUIDv4()
	devID2, _ := newUUIDv4()
	for _, devID := range []string{devID1, devID2} {
		if err := memStore.UpsertDevice(ctx, Device{
			ID:       devID,
			TenantID: clientA.ID,
			Hostname: "ACME-PC",
			OSName:   "Windows 11 Pro",
			Status:   "active",
			LastSeen: now,
		}); err != nil {
			t.Fatal(err)
		}
	}

	templateID, _ := newUUIDv4()
	template := PolicyTemplate{
		ID:          templateID,
		Name:        "Test Template",
		Description: "Test template for override",
		IsBuiltin:   false,
		CreatedBy:   owner.ID,
		CreatedAt:   now,
		UpdatedAt:   now,
		Version:     1,
		Settings:    json.RawMessage(`{}`),
	}
	_, err = memStore.CreatePolicyTemplate(ctx, template, json.RawMessage(`{}`), owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Set overrides on both devices
	if _, err := memStore.SetDevicePolicyOverride(ctx, devID1, templateID, 1, owner.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := memStore.SetDevicePolicyOverride(ctx, devID2, templateID, 1, owner.ID); err != nil {
		t.Fatal(err)
	}

	ownerCookie, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	doReq := func(method, path string, body any, ck, csrf string) *httptest.ResponseRecorder {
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

	mintOverrideDeleteStepUp := func(cid, did string) *auth.ActionStepUpProof {
		t.Helper()
		payload := map[string]any{
			"client_id": cid,
			"device_id": did,
		}
		rec := doReq(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionPolicyOverrideDelete,
			"payload":     payload,
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin: %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: ownerKey.assert(t, out.Challenge, rp),
		}
	}

	t.Run("different device rejected", func(t *testing.T) {
		// Approve for devID1
		proof := mintOverrideDeleteStepUp(clientA.ID, devID1)
		// Try to execute for devID2
		rec := doReq(http.MethodDelete, "/api/v1/clients/"+clientA.ID+"/devices/"+devID2+"/policy-override", map[string]any{
			"stepup": proof,
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("different device = %d, want 403", rec.Code)
		}
		var resp map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if resp["error"] != "step_up_verification_failed" {
			t.Fatalf("expected step_up_verification_failed, got %v", resp)
		}
	})
}

// TestPolicyStepUpViewerRejected verifies viewer role is rejected with 403.
func TestPolicyStepUpViewerRejected(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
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

	// Create owner first
	ownerKey := newAPITestKey(t, "policy-viewer-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}

	clientA, err := memStore.CreateClient(ctx, Client{Name: "Acme Ltd", Country: "NZ", ContactEmail: "it@acme.co.nz"})
	if err != nil {
		t.Fatal(err)
	}

	// Create a viewer admin via invite
	invTok, _, _ := authSvc.CreateInvite(ctx, owner.ID, "viewer@ruru.local", auth.RoleViewer, []string{clientA.ID})
	viewerKey := newAPITestKey(t, "policy-viewer")
	vRegID, vRegCh, _, _, _ := authSvc.BeginInviteAcceptance(ctx, invTok, "127.0.0.1:4200")
	viewer, err := authSvc.AcceptInvite(ctx, vRegID, invTok, "Viewer", "ViewerPass!1234", viewerKey.register(t, base64.RawURLEncoding.EncodeToString(vRegCh), rp))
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
		Description: "Test template",
		IsBuiltin:   false,
		CreatedBy:   owner.ID,
		CreatedAt:   now,
		UpdatedAt:   now,
		Version:     1,
		Settings:    json.RawMessage(`{}`),
	}
	_, err = memStore.CreatePolicyTemplate(ctx, template, json.RawMessage(`{}`), owner.ID)
	if err != nil {
		t.Fatal(err)
	}

	ownerCookie, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	viewerCookie, viewerSess, err := authSvc.RotateSession(ctx, viewer.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	viewerCSRF := auth.CSRFTokenForSession(viewerSess)

	doReq := func(method, path string, body any, ck, csrf string) *httptest.ResponseRecorder {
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

	activeDeviceIDs := []string{devID}
	sort.Strings(activeDeviceIDs)
	deviceIDsJSON, _ := json.Marshal(activeDeviceIDs)
	hash := sha256.Sum256(deviceIDsJSON)
	deviceIDsSHA256 := hex.EncodeToString(hash[:])

	mintPolicyAssignStepUp := func(cid, tid string, tver int64, sha256 string) *auth.ActionStepUpProof {
		t.Helper()
		payload := map[string]any{
			"client_id":         cid,
			"template_id":       tid,
			"template_version":  tver,
			"device_ids_sha256": sha256,
		}
		rec := doReq(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionPolicyAssign,
			"payload":     payload,
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin: %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: ownerKey.assert(t, out.Challenge, rp),
		}
	}

	mintOverrideSetStepUp := func(cid, did, tid string, tver int64) *auth.ActionStepUpProof {
		t.Helper()
		payload := map[string]any{
			"client_id":        cid,
			"device_id":        did,
			"template_id":      tid,
			"template_version": tver,
		}
		rec := doReq(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionPolicyOverrideSet,
			"payload":     payload,
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin: %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: ownerKey.assert(t, out.Challenge, rp),
		}
	}

	mintOverrideDeleteStepUp := func(cid, did string) *auth.ActionStepUpProof {
		t.Helper()
		payload := map[string]any{
			"client_id": cid,
			"device_id": did,
		}
		rec := doReq(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionPolicyOverrideDelete,
			"payload":     payload,
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin: %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: ownerKey.assert(t, out.Challenge, rp),
		}
	}

	// Set override first for delete test
	if _, err := memStore.SetDevicePolicyOverride(ctx, devID, templateID, 1, owner.ID); err != nil {
		t.Fatal(err)
	}

	t.Run("viewer assign rejected", func(t *testing.T) {
		proof := mintPolicyAssignStepUp(clientA.ID, templateID, 1, deviceIDsSHA256)
		rec := doReq(http.MethodPut, "/api/v1/clients/"+clientA.ID+"/policy-assignment", map[string]any{
			"template_id":      templateID,
			"template_version": 1,
			"stepup":           proof,
		}, viewerCookie, viewerCSRF)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer assign = %d, want 403", rec.Code)
		}
	})

	t.Run("viewer override set rejected", func(t *testing.T) {
		proof := mintOverrideSetStepUp(clientA.ID, devID, templateID, 1)
		rec := doReq(http.MethodPut, "/api/v1/clients/"+clientA.ID+"/devices/"+devID+"/policy-override", map[string]any{
			"template_id":      templateID,
			"template_version": 1,
			"stepup":           proof,
		}, viewerCookie, viewerCSRF)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer override set = %d, want 403", rec.Code)
		}
	})

	t.Run("viewer override delete rejected", func(t *testing.T) {
		proof := mintOverrideDeleteStepUp(clientA.ID, devID)
		rec := doReq(http.MethodDelete, "/api/v1/clients/"+clientA.ID+"/devices/"+devID+"/policy-override", map[string]any{
			"stepup": proof,
		}, viewerCookie, viewerCSRF)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer override delete = %d, want 403", rec.Code)
		}
	})
}
