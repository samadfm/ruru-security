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
	"github.com/ruru-security/ruru/internal/signedcmd"
)

func TestSoftwareInstallStepUpSignedCommandAndAudit(t *testing.T) {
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

	ownerKey := newAPITestKey(t, "sw-install-owner")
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

	mintSoftwareInstallStepUp := func(cid, pkgID, src, ver string, targetIDs []string) *auth.ActionStepUpProof {
		t.Helper()
		payload := map[string]any{
			"client_id":        cid,
			"package_id":       pkgID,
			"source":           src,
			"version":          ver,
			"installer_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"target_ids":       targetIDs,
			"target_count":     len(targetIDs),
		}
		rec := doReq(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionSoftwareInstall,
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

	// Create a catalogue entry first (owner only)
	catReq := map[string]any{
		"package_id":       "Test.PackageA",
		"source":           "winget",
		"version":          "1.0.0",
		"installer_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"display_name":     "Test Package A",
		"publisher":        "Test Publisher",
		"description":      "Test package for software install",
		"is_enabled":       true,
	}
	catRec := doReq(http.MethodPost, "/api/v1/software-catalogue", catReq, ownerCookie, ownerCSRF)
	if catRec.Code != http.StatusCreated {
		t.Fatalf("create catalogue entry = %d: %s", catRec.Code, catRec.Body.String())
	}
	var catEntry SoftwareCatalogueEntry
	_ = json.Unmarshal(catRec.Body.Bytes(), &catEntry)

	// Add to client catalogue
	clientCatRec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software-catalogue", map[string]any{
		"catalogue_id": catEntry.ID,
	}, ownerCookie, ownerCSRF)
	if clientCatRec.Code != http.StatusCreated {
		t.Fatalf("add to client catalogue = %d: %s", clientCatRec.Code, clientCatRec.Body.String())
	}

	// 1. Without step-up proof -> 403
	noStepUpRec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software/install", map[string]any{
		"targets":          []string{devID},
		"package_id":       "Test.PackageA",
		"source":           "winget",
		"version":          "1.0.0",
		"installer_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}, ownerCookie, ownerCSRF)
	if noStepUpRec.Code != http.StatusForbidden {
		t.Fatalf("missing step-up = %d, want 403", noStepUpRec.Code)
	}
	var noStepUpResp map[string]string
	_ = json.Unmarshal(noStepUpRec.Body.Bytes(), &noStepUpResp)
	if noStepUpResp["error"] != "step_up_required" || noStepUpResp["action_type"] != StepUpActionSoftwareInstall {
		t.Fatalf("unexpected step-up error response: %+v", noStepUpResp)
	}

	// 2. Valid step-up creates exactly one signed command with correct envelope
	okProof := mintSoftwareInstallStepUp(clientA.ID, "Test.PackageA", "winget", "1.0.0", []string{devID})
	createRec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software/install", map[string]any{
		"targets":          []string{devID},
		"package_id":       "Test.PackageA",
		"source":           "winget",
		"version":          "1.0.0",
		"installer_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"stepup":           okProof,
	}, ownerCookie, ownerCSRF)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create software install command = %d: %s", createRec.Code, createRec.Body.String())
	}

	var createdResp struct {
		Command          SignedCommandRecord `json:"command"`
		CanonicalPayload string              `json:"canonical_payload"`
		ChallengeB64URL  string              `json:"challenge_b64url"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &createdResp); err != nil {
		t.Fatal(err)
	}

	// Verify command envelope
	cmd := createdResp.Command
	if cmd.CommandID == "" {
		t.Fatal("command_id is empty")
	}
	if cmd.ClientID != clientA.ID {
		t.Fatalf("client_id mismatch: got %s want %s", cmd.ClientID, clientA.ID)
	}
	if cmd.Action != signedcmd.ActionSoftwareInstall {
		t.Fatalf("action mismatch: got %s want %s", cmd.Action, signedcmd.ActionSoftwareInstall)
	}
	if len(cmd.Targets) != 1 || cmd.Targets[0] != devID {
		t.Fatalf("targets mismatch: got %v want [%s]", cmd.Targets, devID)
	}
	if cmd.Status != CommandStatusPendingSignatures {
		t.Fatalf("status = %q, want pending_signatures", cmd.Status)
	}
	if cmd.RequiredSignatures != 2 {
		t.Fatalf("required_signatures = %d, want 2", cmd.RequiredSignatures)
	}
	if cmd.CreatedBy != owner.ID {
		t.Fatalf("created_by mismatch: got %s want %s", cmd.CreatedBy, owner.ID)
	}

	// Verify envelope params
	var envParams map[string]string
	if err := json.Unmarshal(cmd.Envelope.Params, &envParams); err != nil {
		t.Fatalf("envelope params unmarshal: %v", err)
	}
	if envParams["package_id"] != "Test.PackageA" {
		t.Fatalf("package_id in envelope = %s, want Test.PackageA", envParams["package_id"])
	}
	if envParams["source"] != "winget" {
		t.Fatalf("source in envelope = %s, want winget", envParams["source"])
	}
	if envParams["version"] != "1.0.0" {
		t.Fatalf("version in envelope = %s, want 1.0.0", envParams["version"])
	}
	if envParams["installer_sha256"] != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("installer_sha256 in envelope mismatch")
	}

	// 3. Verify audit entry written
	audits, _ := memStore.ListAudit(ctx, AuditQuery{ClientID: clientA.ID, Limit: 20})
	foundCommandCreated := false
	for _, a := range audits {
		if a.Action == "command.created" && a.Target == cmd.CommandID {
			foundCommandCreated = true
			if a.Details["command_action"] != signedcmd.ActionSoftwareInstall {
				t.Fatalf("audit command_action = %s, want %s", a.Details["command_action"], signedcmd.ActionSoftwareInstall)
			}
			if a.Details["package_id"] != "Test.PackageA" {
				t.Fatalf("audit package_id = %s, want Test.PackageA", a.Details["package_id"])
			}
			if a.Details["source"] != "winget" {
				t.Fatalf("audit source = %s, want winget", a.Details["source"])
			}
			if a.Details["version"] != "1.0.0" {
				t.Fatalf("audit version = %s, want 1.0.0", a.Details["version"])
			}
			break
		}
	}
	if !foundCommandCreated {
		t.Fatal("audit entry command.created not found for software install command")
	}

	// 4. Verify exactly one command was created
	cmds, _ := memStore.ListSignedCommands(ctx, clientA.ID, 10)
	if len(cmds) != 1 {
		t.Fatalf("expected exactly 1 command, got %d", len(cmds))
	}
	if cmds[0].CommandID != cmd.CommandID {
		t.Fatalf("command ID mismatch in list")
	}
}

// TestSoftwareInstallStepUpTargetIDBinding verifies that step-up binds exact target device IDs.
// A request with different targets than approved must be rejected.
func TestSoftwareInstallStepUpTargetIDBinding(t *testing.T) {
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

	ownerKey := newAPITestKey(t, "sw-install-target-binding")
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

	mintStepUpWithTargetIDs := func(cid, pkgID, src, ver string, targetIDs []string) *auth.ActionStepUpProof {
		t.Helper()
		payload := map[string]any{
			"client_id":        cid,
			"package_id":       pkgID,
			"source":           src,
			"version":          ver,
			"installer_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"target_ids":       targetIDs,
			"target_count":     len(targetIDs),
		}
		rec := doReq(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionSoftwareInstall,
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

	// Create catalogue entry
	catReq := map[string]any{
		"package_id":       "Test.PackageA",
		"source":           "winget",
		"version":          "1.0.0",
		"installer_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"display_name":     "Test Package A",
		"publisher":        "Test Publisher",
		"description":      "Test package",
		"is_enabled":       true,
	}
	catRec := doReq(http.MethodPost, "/api/v1/software-catalogue", catReq, ownerCookie, ownerCSRF)
	if catRec.Code != http.StatusCreated {
		t.Fatalf("create catalogue entry = %d: %s", catRec.Code, catRec.Body.String())
	}
	var catEntry SoftwareCatalogueEntry
	_ = json.Unmarshal(catRec.Body.Bytes(), &catEntry)

	clientCatRec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software-catalogue", map[string]any{
		"catalogue_id": catEntry.ID,
	}, ownerCookie, ownerCSRF)
	if clientCatRec.Code != http.StatusCreated {
		t.Fatalf("add to client catalogue = %d: %s", clientCatRec.Code, clientCatRec.Body.String())
	}

	t.Run("different targets rejected", func(t *testing.T) {
		// Approve for devID1 only
		proof := mintStepUpWithTargetIDs(clientA.ID, "Test.PackageA", "winget", "1.0.0", []string{devID1})
		// Try to execute with devID2 (different target)
		rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software/install", map[string]any{
			"targets":          []string{devID2},
			"package_id":       "Test.PackageA",
			"source":           "winget",
			"version":          "1.0.0",
			"installer_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"stepup":           proof,
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("different targets = %d, want 403", rec.Code)
		}
		var resp map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if resp["error"] != "step_up_verification_failed" {
			t.Fatalf("expected step_up_verification_failed, got %v", resp)
		}
	})

	t.Run("order of targets does not matter", func(t *testing.T) {
		// Approve for [devID2, devID1] (reverse order)
		proof := mintStepUpWithTargetIDs(clientA.ID, "Test.PackageA", "winget", "1.0.0", []string{devID2, devID1})
		// Execute with [devID1, devID2] (different order)
		rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software/install", map[string]any{
			"targets":          []string{devID1, devID2},
			"package_id":       "Test.PackageA",
			"source":           "winget",
			"version":          "1.0.0",
			"installer_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"stepup":           proof,
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusCreated {
			t.Fatalf("order independence = %d: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("duplicate targets in request rejected", func(t *testing.T) {
		rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software/install", map[string]any{
			"targets":          []string{devID1, devID1},
			"package_id":       "Test.PackageA",
			"source":           "winget",
			"version":          "1.0.0",
			"installer_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("duplicate targets = %d, want 400", rec.Code)
		}
		var resp map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if resp["error"] != "duplicate target device id" {
			t.Fatalf("expected duplicate target device id error, got %v", resp)
		}
	})

	t.Run("empty target ID rejected", func(t *testing.T) {
		rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software/install", map[string]any{
			"targets":          []string{"", devID1},
			"package_id":       "Test.PackageA",
			"source":           "winget",
			"version":          "1.0.0",
			"installer_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("empty target = %d, want 400", rec.Code)
		}
	})

	t.Run("non-UUID target ID rejected", func(t *testing.T) {
		rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software/install", map[string]any{
			"targets":          []string{"not-a-uuid", devID1},
			"package_id":       "Test.PackageA",
			"source":           "winget",
			"version":          "1.0.0",
			"installer_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("non-uuid target = %d, want 400", rec.Code)
		}
	})

	t.Run("zero targets rejected", func(t *testing.T) {
		rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software/install", map[string]any{
			"targets":          []string{},
			"package_id":       "Test.PackageA",
			"source":           "winget",
			"version":          "1.0.0",
			"installer_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("zero targets = %d, want 400", rec.Code)
		}
		var resp map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if resp["error"] != "at least one target device is required" {
			t.Fatalf("expected 'at least one target device is required', got %v", resp)
		}
	})
}

// TestSoftwareUninstallStepUpTargetIDBinding verifies step-up target ID binding for uninstall.
func TestSoftwareUninstallStepUpTargetIDBinding(t *testing.T) {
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

	ownerKey := newAPITestKey(t, "sw-uninstall-target-binding")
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

	mintUninstallStepUpWithTargetIDs := func(cid, pkgID, ver string, targetIDs []string) *auth.ActionStepUpProof {
		t.Helper()
		payload := map[string]any{
			"client_id":    cid,
			"package_id":   pkgID,
			"version":      ver,
			"target_ids":   targetIDs,
			"target_count": len(targetIDs),
		}
		rec := doReq(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionSoftwareUninstall,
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

	// Create catalogue entry for uninstall (using same package ID pattern)
	catReq := map[string]any{
		"package_id":       "Test.PackageB",
		"source":           "winget",
		"version":          "2.0.0",
		"installer_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"display_name":     "Test Package B",
		"publisher":        "Test Publisher",
		"description":      "Test package for uninstall",
		"is_enabled":       true,
	}
	catRec := doReq(http.MethodPost, "/api/v1/software-catalogue", catReq, ownerCookie, ownerCSRF)
	if catRec.Code != http.StatusCreated {
		t.Fatalf("create catalogue entry = %d: %s", catRec.Code, catRec.Body.String())
	}
	var catEntry SoftwareCatalogueEntry
	_ = json.Unmarshal(catRec.Body.Bytes(), &catEntry)

	clientCatRec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software-catalogue", map[string]any{
		"catalogue_id": catEntry.ID,
	}, ownerCookie, ownerCSRF)
	if clientCatRec.Code != http.StatusCreated {
		t.Fatalf("add to client catalogue = %d: %s", clientCatRec.Code, clientCatRec.Body.String())
	}

	t.Run("different targets rejected", func(t *testing.T) {
		proof := mintUninstallStepUpWithTargetIDs(clientA.ID, "Test.PackageB", "2.0.0", []string{devID1})
		rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software/uninstall", map[string]any{
			"targets":          []string{devID2},
			"package_id":       "Test.PackageB",
			"version":          "2.0.0",
			"uninstall_string": "winget uninstall --id Test.PackageB --version 2.0.0 --disable-interactivity",
			"stepup":           proof,
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("different targets = %d, want 403", rec.Code)
		}
		var resp map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if resp["error"] != "step_up_verification_failed" {
			t.Fatalf("expected step_up_verification_failed, got %v", resp)
		}
	})

	t.Run("order of targets does not matter", func(t *testing.T) {
		proof := mintUninstallStepUpWithTargetIDs(clientA.ID, "Test.PackageB", "2.0.0", []string{devID2, devID1})
		rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software/uninstall", map[string]any{
			"targets":          []string{devID1, devID2},
			"package_id":       "Test.PackageB",
			"version":          "2.0.0",
			"uninstall_string": "winget uninstall --id Test.PackageB --version 2.0.0 --disable-interactivity",
			"stepup":           proof,
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusCreated {
			t.Fatalf("order independence = %d: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("duplicate targets in request rejected", func(t *testing.T) {
		rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software/uninstall", map[string]any{
			"targets":          []string{devID1, devID1},
			"package_id":       "Test.PackageB",
			"version":          "2.0.0",
			"uninstall_string": "winget uninstall --id Test.PackageB --version 2.0.0 --disable-interactivity",
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("duplicate targets = %d, want 400", rec.Code)
		}
		var resp map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if resp["error"] != "duplicate target device id" {
			t.Fatalf("expected duplicate target device id error, got %v", resp)
		}
	})

	t.Run("empty target ID rejected", func(t *testing.T) {
		rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software/uninstall", map[string]any{
			"targets":          []string{"", devID1},
			"package_id":       "Test.PackageB",
			"version":          "2.0.0",
			"uninstall_string": "winget uninstall --id Test.PackageB --version 2.0.0 --disable-interactivity",
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("empty target = %d, want 400", rec.Code)
		}
	})

	t.Run("non-UUID target ID rejected", func(t *testing.T) {
		rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software/uninstall", map[string]any{
			"targets":          []string{"not-a-uuid", devID1},
			"package_id":       "Test.PackageB",
			"version":          "2.0.0",
			"uninstall_string": "winget uninstall --id Test.PackageB --version 2.0.0 --disable-interactivity",
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("non-uuid target = %d, want 400", rec.Code)
		}
	})

	t.Run("zero targets rejected", func(t *testing.T) {
		rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/software/uninstall", map[string]any{
			"targets":          []string{},
			"package_id":       "Test.PackageB",
			"version":          "2.0.0",
			"uninstall_string": "winget uninstall --id Test.PackageB --version 2.0.0 --disable-interactivity",
		}, ownerCookie, ownerCSRF)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("zero targets = %d, want 400", rec.Code)
		}
		var resp map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if resp["error"] != "at least one target device is required" {
			t.Fatalf("expected 'at least one target device is required', got %v", resp)
		}
	})
}
