// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

// TestPgScriptRunRequiresStepUpAndClientScope runs the real script run handler
// against the migrated PostgreSQL database (RURU_TEST_API_DSN). It proves that
// running a script on devices requires a valid passkey step-up proof, that a
// valid proof creates a pending signed command, and that a device belonging to
// another client is refused.
func TestPgScriptRunRequiresStepUpAndClientScope(t *testing.T) {
	pg := newPg(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

	// The installation owner (MSP admin) reaches any client-scoped route.
	origResolve := pg.Resolve
	pg.Resolve = func(ctx context.Context) ([]string, bool, error) {
		if _, adm, ok := auth.PrincipalFromContext(ctx); ok && adm != nil &&
			(adm.Role == auth.RoleOwner || adm.Role == auth.RoleMSPAdmin) {
			return nil, true, nil
		}
		if origResolve != nil {
			return origResolve(ctx)
		}
		return nil, false, ErrNoScope
	}

	authStore := auth.NewPgStore(pg.DB)
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           pg,
		Auth:            authSvc,
		SetupGate:       setupGate(t, pg),
		Now:             clock,
	})
	if err != nil {
		t.Fatal(err)
	}

	ownerKey := newAPITestKey(t, "pg-script-run-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "pg-script-owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "pg-script-owner@ruru.local", "Owner", "OwnerStrongPass!1234",
		ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = pg.DB.InInstallation(context.Background(), false, false, func(tx pgx.Tx) error {
			_, err := tx.Exec(context.Background(), `DELETE FROM admins WHERE id = $1::uuid`, owner.ID)
			return err
		})
	})
	sessTok, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	clientA, err := pg.CreateClient(asMSP(ctx), Client{Name: "Script Client A", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}
	clientB, err := pg.CreateClient(asMSP(ctx), Client{Name: "Script Client B", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}

	devA1, _ := newUUIDv4()
	devA2, _ := newUUIDv4()
	devB, _ := newUUIDv4()
	for _, d := range []struct {
		id, tenant, host string
	}{
		{devA1, clientA.ID, "SCRIPT-PC01"},
		{devA2, clientA.ID, "SCRIPT-PC02"},
		{devB, clientB.ID, "SCRIPT-PC-B"},
	} {
		if err := pg.CreateDevice(asClient(ctx, d.tenant), serverenroll.NewDevice{
			TenantID:  d.tenant,
			DeviceID:  d.id,
			Status:    "active",
			Serial:    "pg-script-serial-" + d.id[:8],
			NotBefore: now.Add(-time.Hour),
			NotAfter:  now.Add(time.Hour),
			Hostname:  d.host,
		}); err != nil {
			t.Fatal(err)
		}
	}

	scriptID, _ := newUUIDv4()
	if _, err := pg.CreateScriptLibrary(asClient(ctx, clientA.ID), ScriptLibraryRecord{
		ID:         scriptID,
		TenantID:   clientA.ID,
		Name:       "Pg Test Script",
		ScriptType: "powershell",
		CreatedBy:  owner.ID,
		CreatedAt:  now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.CreateScriptVersion(asClient(ctx, clientA.ID), ScriptVersionRecord{
		ScriptID:      scriptID,
		TenantID:      clientA.ID,
		Version:       1,
		Content:       "Get-Date",
		ContentSHA256: strings.Repeat("a", 64),
		ParamsSchema:  json.RawMessage(`{}`),
		CreatedBy:     owner.ID,
		CreatedAt:     now,
	}); err != nil {
		t.Fatal(err)
	}

	h := srv.Handler()
	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(auth.BuildSessionCookie(sessTok))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, ownerCSRF)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	mintStepUp := func(targets []string, params map[string]any) *auth.ActionStepUpProof {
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
			t.Fatalf("stepup/begin: %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return &auth.ActionStepUpProof{StepUpID: out.StepUpID, Assertion: ownerKey.assert(t, out.Challenge, rp)}
	}

	run := func(targets []string, params map[string]any, proof *auth.ActionStepUpProof) *httptest.ResponseRecorder {
		t.Helper()
		body := map[string]any{"targets": targets, "script_id": scriptID, "version": 1, "params": params}
		if proof != nil {
			body["stepup"] = proof
		}
		return doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/scripts/run", body)
	}

	params := map[string]any{"folder": "C:\\Temp", "depth": float64(2)}

	// No step-up proof: step_up_required, no command is created.
	if rec := run([]string{devA1}, params, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("missing step up = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Valid proof: creates a pending signed command for the client's own device.
	proof := mintStepUp([]string{devA1}, params)
	if rec := run([]string{devA1}, params, proof); rec.Code != http.StatusCreated {
		t.Fatalf("valid script run = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	cmds, err := pg.ListSignedCommands(asMSP(ctx), clientA.ID, 50)
	if err != nil {
		t.Fatalf("ListSignedCommands: %v", err)
	}
	found := false
	for _, c := range cmds {
		if c.Action == signedcmd.ActionScriptRun {
			for _, target := range c.Targets {
				if target == devA1 {
					found = true
				}
			}
		}
	}
	if !found {
		t.Fatal("no pending script.run signed command for the target device")
	}

	// Cross-client device: the device belongs to client B, so client A cannot
	// run a script on it. The handler answers 400 device not found in this client.
	crossProof := mintStepUp([]string{devB}, params)
	if rec := run([]string{devB}, params, crossProof); rec.Code != http.StatusBadRequest {
		t.Fatalf("cross client device = %d, want 400: %s", rec.Code, rec.Body.String())
	}
}
