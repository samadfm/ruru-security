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

func TestWindowsUpdateInstallStepUpSignedCommandAndAudit(t *testing.T) {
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

	ownerKey := newAPITestKey(t, "windows-update-owner")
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
	var devIDs []string
	for _, host := range []string{"ACME-PC01", "ACME-PC02"} {
		id, _ := newUUIDv4()
		devIDs = append(devIDs, id)
		if err := memStore.UpsertDevice(ctx, Device{ID: id, TenantID: clientA.ID, Hostname: host, OSName: "Windows 11 Pro", Status: "active", LastSeen: now}); err != nil {
			t.Fatal(err)
		}
	}

	ownerCookie, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)
	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(auth.BuildSessionCookie(ownerCookie))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, ownerCSRF)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	mint := func(targets []string, kb string) *auth.ActionStepUpProof {
		t.Helper()
		rec := doReq(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionWindowsUpdateInstall,
			"payload": map[string]any{
				"client_id":    clientA.ID,
				"device_id":    targets[0],
				"kb":           kb,
				"target_count": len(targets),
				"target_ids":   targets,
			},
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin windows_update.install: %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return &auth.ActionStepUpProof{StepUpID: out.StepUpID, Assertion: ownerKey.assert(t, out.Challenge, rp)}
	}
	run := func(targets []string, kb string, proof *auth.ActionStepUpProof) *httptest.ResponseRecorder {
		body := map[string]any{"targets": targets, "kb": kb}
		if proof != nil {
			body["stepup"] = proof
		}
		return doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/updates/install", body)
	}

	// No proof: 403 step_up_required.
	noProof := run([]string{devIDs[0]}, "KB5048685", nil)
	if noProof.Code != http.StatusForbidden {
		t.Fatalf("missing step up = %d, want 403: %s", noProof.Code, noProof.Body.String())
	}

	// Invalid KB format: 400.
	badKB := run([]string{devIDs[0]}, "invalid-kb", mint([]string{devIDs[0]}, "KB5048685"))
	if badKB.Code != http.StatusBadRequest {
		t.Fatalf("invalid kb = %d, want 400: %s", badKB.Code, badKB.Body.String())
	}

	// Proof minted for device 0 cannot run on device 1.
	if rec := run([]string{devIDs[1]}, "KB5048685", mint([]string{devIDs[0]}, "KB5048685")); rec.Code != http.StatusForbidden {
		t.Fatalf("swapped target = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Proof for KB5048685 cannot install KB5048100.
	if rec := run([]string{devIDs[0]}, "KB5048100", mint([]string{devIDs[0]}, "KB5048685")); rec.Code != http.StatusForbidden {
		t.Fatalf("swapped kb = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Exact match succeeds.
	if rec := run([]string{devIDs[0]}, "KB5048685", mint([]string{devIDs[0]}, "KB5048685")); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("valid windows update install = %d, want 201: %s", rec.Code, rec.Body.String())
	}

	// Verify audit entry was written.
	audit, _ := memStore.ListAudit(ctx, AuditQuery{ClientID: clientA.ID, Limit: 100})
	found := false
	for _, a := range audit {
		if a.Action == "command.created" && a.Details["kb"] == "KB5048685" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("no audit entry for windows_update.install command.created")
	}
}
