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

	"github.com/jackc/pgx/v5"
	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

// TestPgRMMUninstallRequiresStepUpAndDeviceScope runs the real software
// uninstall handler against the migrated PostgreSQL database
// (RURU_TEST_API_DSN). It proves that uninstalling software from devices
// requires a valid passkey step-up proof, that a valid proof stores a signed
// command row for the target device only, that a Viewer is refused, and that
// an admin of another client cannot reach the device.
func TestPgRMMUninstallRequiresStepUpAndDeviceScope(t *testing.T) {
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

	ownerKey := newAPITestKey(t, "pg-rmm-uninstall-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "pg-rmm-uninstall-owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "pg-rmm-uninstall-owner@ruru.local", "Owner", "OwnerStrongPass!1234",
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

	clientA, err := pg.CreateClient(asMSP(ctx), Client{Name: "RMM Uninstall Client A", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}
	clientB, err := pg.CreateClient(asMSP(ctx), Client{Name: "RMM Uninstall Client B", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}

	devA1, _ := newUUIDv4()
	devA2, _ := newUUIDv4()
	devB, _ := newUUIDv4()
	for _, d := range []struct {
		id, tenant, host string
	}{
		{devA1, clientA.ID, "UNINSTALL-PC01"},
		{devA2, clientA.ID, "UNINSTALL-PC02"},
		{devB, clientB.ID, "UNINSTALL-PC-B"},
	} {
		if err := pg.CreateDevice(asClient(ctx, d.tenant), serverenroll.NewDevice{
			TenantID:  d.tenant,
			DeviceID:  d.id,
			Status:    "active",
			Serial:    "pg-rmm-uninstall-serial-" + d.id[:8],
			NotBefore: now.Add(-time.Hour),
			NotAfter:  now.Add(time.Hour),
			Hostname:  d.host,
		}); err != nil {
			t.Fatal(err)
		}
	}

	const packageID = "Ruru.TestAgent"
	const version = "1.0.0"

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
		h := srv.Handler()
		h.ServeHTTP(rec, req)
		return rec
	}

	uninstallPath := "/api/v1/clients/" + clientA.ID + "/software/uninstall"
	uninstall := func(ck, csrf string, targets []string, proof *auth.ActionStepUpProof) *httptest.ResponseRecorder {
		t.Helper()
		body := map[string]any{"targets": targets, "package_id": packageID, "version": version}
		if proof != nil {
			body["stepup"] = proof
		}
		return doReq(ck, csrf, http.MethodPost, uninstallPath, body)
	}

	mintStepUp := func(targets []string) *auth.ActionStepUpProof {
		t.Helper()
		rec := doReq(sessTok, ownerCSRF, http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionSoftwareUninstall,
			"payload": map[string]any{
				"client_id":    clientA.ID,
				"package_id":   packageID,
				"version":      version,
				"target_count": len(targets),
				"target_ids":   targets,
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

	// (1) No step-up proof: refused, no command is created.
	if rec := uninstall(sessTok, ownerCSRF, []string{devA1}, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("missing step up = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// (2) Valid proof: creates a pending signed command row for the target device only.
	proof := mintStepUp([]string{devA1})
	rec := uninstall(sessTok, ownerCSRF, []string{devA1}, proof)
	if rec.Code != http.StatusCreated {
		t.Fatalf("valid uninstall = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		Command struct {
			CommandID string `json:"command_id"`
		} `json:"command"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("parse create response: %v", err)
	}
	if created.Command.CommandID == "" {
		t.Fatal("create response missing command_id")
	}
	cmds, err := pg.ListSignedCommands(asMSP(ctx), clientA.ID, 50)
	if err != nil {
		t.Fatalf("ListSignedCommands: %v", err)
	}
	found := false
	for _, c := range cmds {
		if c.Action == signedcmd.ActionSoftwareUninstall {
			for _, target := range c.Targets {
				if target == devA1 {
					found = true
				}
				if target == devA2 {
					t.Fatal("uninstall command targets a device that was not requested")
				}
			}
		}
	}
	if !found {
		t.Fatal("no pending software.uninstall signed command for the target device")
	}

	// The step-up authorizes creation; the command needs the required admin
	// signatures (2 for software.uninstall per B-017 R2.6) before the agent
	// can poll it.
	if _, err := pg.AddCommandSignature(asMSP(ctx), clientA.ID, created.Command.CommandID,
		signedcmd.Signature{KeyID: "admin-1"}); err != nil {
		t.Fatalf("AddCommandSignature admin-1: %v", err)
	}
	if _, err := pg.AddCommandSignature(asMSP(ctx), clientA.ID, created.Command.CommandID,
		signedcmd.Signature{KeyID: "admin-2"}); err != nil {
		t.Fatalf("AddCommandSignature admin-2: %v", err)
	}

	// Agent command poll for the targeted device returns the command.
	pendingA1, err := pg.ListPendingDeviceCommands(asClient(ctx, clientA.ID), clientA.ID, devA1, pollTimeForCommand(cmds, created.Command.CommandID, now.Add(time.Minute)))
	if err != nil {
		t.Fatalf("ListPendingDeviceCommands devA1: %v", err)
	}
	if len(pendingA1) != 1 {
		t.Fatalf("device A1 poll = %d commands, want 1", len(pendingA1))
	}
	if pendingA1[0].Action != signedcmd.ActionSoftwareUninstall {
		t.Fatalf("pending action = %q, want %q", pendingA1[0].Action, signedcmd.ActionSoftwareUninstall)
	}

	// Poll for another device in the same client returns nothing: the command
	// is stored for the target device only.
	pendingA2, err := pg.ListPendingDeviceCommands(asClient(ctx, clientA.ID), clientA.ID, devA2, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("ListPendingDeviceCommands devA2: %v", err)
	}
	if len(pendingA2) != 0 {
		t.Fatalf("device A2 poll = %d commands, want 0", len(pendingA2))
	}

	// Poll for a device in another client returns nothing.
	pendingB, err := pg.ListPendingDeviceCommands(asClient(ctx, clientB.ID), clientB.ID, devB, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("ListPendingDeviceCommands devB: %v", err)
	}
	if len(pendingB) != 0 {
		t.Fatalf("device B poll = %d commands, want 0", len(pendingB))
	}

	// (3) Viewer role: refused even though the viewer is scoped to client A.
	mintAdminSession := func(email string, role auth.Role, tenants []string) (string, string) {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, role, tenants)
		if err != nil {
			t.Fatalf("CreateInvite(%s): %v", email, err)
		}
		key := newAPITestKey(t, "key-"+email)
		rID, rCh, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4210")
		if err != nil {
			t.Fatalf("BeginInviteAcceptance(%s): %v", email, err)
		}
		adm, err := authSvc.AcceptInvite(ctx, rID, tok, email, "StrongInvitePass!1234", key.register(t, base64.RawURLEncoding.EncodeToString(rCh), rp))
		if err != nil {
			t.Fatalf("AcceptInvite(%s): %v", email, err)
		}
		ck, sess, err := authSvc.RotateSession(ctx, adm.ID, "", "", "127.0.0.1:4210", false)
		if err != nil {
			t.Fatalf("RotateSession(%s): %v", email, err)
		}
		return ck, auth.CSRFTokenForSession(sess)
	}

	viewerCk, viewerCSRF := mintAdminSession("viewer@uninstall.local", auth.RoleViewer, []string{clientA.ID})
	if rec := uninstall(viewerCk, viewerCSRF, []string{devA1}, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer uninstall = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// (4) An admin of another client cannot reach client A's devices: the
	// client scope middleware refuses the request.
	clientBCk, clientBCSRF := mintAdminSession("tech@uninstall-b.local", auth.RoleClientAdmin, []string{clientB.ID})
	if rec := uninstall(clientBCk, clientBCSRF, []string{devA1}, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("other client admin uninstall = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// (5) Client A admin cannot target a device that belongs to client B:
	// the handler verifies each target device is in this client before any
	// command is signed. Without this check a foreign device id is accepted.
	otherProof := mintStepUp([]string{devB})
	if rec := uninstall(sessTok, ownerCSRF, []string{devB}, otherProof); rec.Code != http.StatusNotFound {
		t.Fatalf("other client device = %d, want 404: %s", rec.Code, rec.Body.String())
	}
}
