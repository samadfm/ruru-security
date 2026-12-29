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

func TestScriptRunStepUpBindsTargetsAndParams(t *testing.T) {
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

	ownerKey := newAPITestKey(t, "script-run-owner")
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
	scriptID, _ := newUUIDv4()
	if _, err := memStore.CreateScriptLibrary(ctx, ScriptLibraryRecord{ID: scriptID, TenantID: clientA.ID, Name: "Test script", ScriptType: "powershell", CreatedBy: owner.ID, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := memStore.CreateScriptVersion(ctx, ScriptVersionRecord{ID: "ver-1", ScriptID: scriptID, TenantID: clientA.ID, Version: 1, Content: "Get-Date", ContentSHA256: "abc", ParamsSchema: json.RawMessage(`{}`), CreatedBy: owner.ID, CreatedAt: now}); err != nil {
		t.Fatal(err)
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
	mint := func(targets []string, params map[string]any) *auth.ActionStepUpProof {
		t.Helper()
		sum, err := canonicalScriptParamsSHA256(params)
		if err != nil {
			t.Fatal(err)
		}
		rec := doReq(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionScriptRun,
			"payload": map[string]any{
				"client_id":     clientA.ID,
				"script_id":     scriptID,
				"version":       1,
				"target_count":  len(targets),
				"target_ids":    targets,
				"params_sha256": sum,
			},
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin script.run: %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return &auth.ActionStepUpProof{StepUpID: out.StepUpID, Assertion: ownerKey.assert(t, out.Challenge, rp)}
	}
	run := func(targets []string, params map[string]any, proof *auth.ActionStepUpProof) *httptest.ResponseRecorder {
		body := map[string]any{"targets": targets, "script_id": scriptID, "version": 1, "params": params}
		if proof != nil {
			body["stepup"] = proof
		}
		return doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/scripts/run", body)
	}

	params := map[string]any{"folder": "C:\\Temp", "depth": float64(2)}

	// Legacy payload without target ids and params hash is rejected at begin.
	legacy := doReq(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
		"action_type": StepUpActionScriptRun,
		"payload":     map[string]any{"client_id": clientA.ID, "script_id": scriptID, "version": 1, "target_count": 1},
	})
	if legacy.Code != http.StatusBadRequest {
		t.Fatalf("legacy script.run payload at begin = %d, want 400", legacy.Code)
	}

	// No proof: 403 step_up_required.
	noProof := run([]string{devIDs[0]}, params, nil)
	if noProof.Code != http.StatusForbidden {
		t.Fatalf("missing step up = %d, want 403: %s", noProof.Code, noProof.Body.String())
	}

	// Proof minted for device 0 cannot run on device 1.
	if rec := run([]string{devIDs[1]}, params, mint([]string{devIDs[0]}, params)); rec.Code != http.StatusForbidden {
		t.Fatalf("swapped target = %d, want 403: %s", rec.Code, rec.Body.String())
	}
	// Proof minted for one parameter set cannot run another.
	other := map[string]any{"folder": "C:\\Windows", "depth": float64(2)}
	if rec := run([]string{devIDs[0]}, other, mint([]string{devIDs[0]}, params)); rec.Code != http.StatusForbidden {
		t.Fatalf("swapped params = %d, want 403: %s", rec.Code, rec.Body.String())
	}
	// Proof for one target cannot be widened to two targets.
	if rec := run([]string{devIDs[0], devIDs[1]}, params, mint([]string{devIDs[0]}, params)); rec.Code != http.StatusForbidden {
		t.Fatalf("widened targets = %d, want 403: %s", rec.Code, rec.Body.String())
	}
	// Exact match succeeds even when the request lists the targets in a different order.
	if rec := run([]string{devIDs[1], devIDs[0]}, params, mint([]string{devIDs[0], devIDs[1]}, params)); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("valid script run = %d, want 201: %s", rec.Code, rec.Body.String())
	}
}
