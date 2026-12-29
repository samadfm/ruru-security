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
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
)

func TestPgRemoteSessionsLifecycleStepUpAndIsolation(t *testing.T) {
	pg := newPg(t)
	origResolve := pg.Resolve
	pg.Resolve = func(ctx context.Context) ([]string, bool, error) {
		if _, adm, ok := auth.PrincipalFromContext(ctx); ok && adm != nil && !adm.Disabled {
			if adm.Role == auth.RoleOwner || adm.Role == auth.RoleMSPAdmin || adm.Role == auth.RoleMSPReadOnly {
				return nil, true, nil
			}
			return adm.AccessibleTenantIDs(), false, nil
		}
		if origResolve != nil {
			return origResolve(ctx)
		}
		return nil, false, ErrNoScope
	}

	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

	authStore := auth.NewPgStore(pg.DB)
	authSvc, err := auth.NewService(auth.Config{
		RP:    rp,
		Store: authStore,
		Now:   clock,
	})
	if err != nil {
		t.Fatalf("auth.NewService: %v", err)
	}

	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           pg,
		Auth:            authSvc,
		Now:             clock,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Create installation owner (MSP admin) with passkey.
	ownerKey := newAPITestKey(t, "remote-pg-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "remote-pg-owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration: %v", err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "remote-pg-owner@ruru.local", "Remote Owner", "RemoteOwnerPass!1234",
		ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	ownerCookie, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatalf("RotateSession owner: %v", err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	// Create two clients (A and B) and one active device in each.
	clientA, err := pg.CreateClient(asMSP(ctx), Client{Name: "Remote Client A", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatalf("CreateClient A: %v", err)
	}
	clientB, err := pg.CreateClient(asMSP(ctx), Client{Name: "Remote Client B", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatalf("CreateClient B: %v", err)
	}

	t.Cleanup(func() {
		_ = pg.DB.InInstallation(context.Background(), false, false, func(tx pgx.Tx) error {
			_, _ = tx.Exec(context.Background(), `DELETE FROM tenants WHERE id = ANY($1::uuid[])`, []string{clientA.ID, clientB.ID})
			_, _ = tx.Exec(context.Background(), `DELETE FROM admins WHERE id = $1::uuid`, owner.ID)
			return nil
		})
	})

	devA, _ := newUUIDv4()
	devB, _ := newUUIDv4()
	if err := pg.CreateDevice(asClient(ctx, clientA.ID), serverenroll.NewDevice{
		TenantID:  clientA.ID,
		DeviceID:  devA,
		Status:    "active",
		Serial:    "remote-pg-serial-a",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(time.Hour),
		Hostname:  "HOST-A",
	}); err != nil {
		t.Fatalf("CreateDevice A: %v", err)
	}
	if err := pg.CreateDevice(asClient(ctx, clientB.ID), serverenroll.NewDevice{
		TenantID:  clientB.ID,
		DeviceID:  devB,
		Status:    "active",
		Serial:    "remote-pg-serial-b",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(time.Hour),
		Hostname:  "HOST-B",
	}); err != nil {
		t.Fatalf("CreateDevice B: %v", err)
	}

	// Create a technician scoped strictly to clientA (non-MSP admin).
	caKey := newAPITestKey(t, "remote-pg-ca")
	caInvPlain, _, err := authSvc.CreateInvite(ctx, owner.ID, "remote-ca@ruru.local", auth.RoleTechnician, []string{clientA.ID})
	if err != nil {
		t.Fatalf("CreateInvite client_admin: %v", err)
	}
	caRegID, caCh, _, _, err := authSvc.BeginInviteAcceptance(ctx, caInvPlain, "127.0.0.1:4200")
	if err != nil {
		t.Fatalf("BeginInviteAcceptance: %v", err)
	}
	clientAdminA, err := authSvc.AcceptInvite(ctx, caRegID, caInvPlain, "remote-ca@ruru.local", "ClientAdminPass!1234",
		caKey.register(t, base64.RawURLEncoding.EncodeToString(caCh), rp))
	if err != nil {
		t.Fatalf("AcceptInvite: %v", err)
	}
	t.Cleanup(func() {
		_ = pg.DB.InInstallation(context.Background(), false, false, func(tx pgx.Tx) error {
			_, _ = tx.Exec(context.Background(), `DELETE FROM admins WHERE id = $1::uuid`, clientAdminA.ID)
			return nil
		})
	})
	caCookie, caSess, err := authSvc.RotateSession(ctx, clientAdminA.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatalf("RotateSession client_admin: %v", err)
	}
	caCSRF := auth.CSRFTokenForSession(caSess)

	doReq := func(cookie, csrf, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.RemoteAddr = "198.51.100.42:54321"
		req.AddCookie(auth.BuildSessionCookie(cookie))
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set(auth.CSRFHeaderName, csrf)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	mintRemoteStepUp := func(clientID, deviceID, mode string) *auth.ActionStepUpProof {
		t.Helper()
		rec := doReq(ownerCookie, ownerCSRF, http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionDeviceRemoteSession,
			"payload": map[string]any{
				"client_id": clientID,
				"device_id": deviceID,
				"mode":      mode,
			},
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin: got %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode stepup/begin: %v", err)
		}
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: ownerKey.assert(t, out.Challenge, rp),
		}
	}

	// Configure relay settings for clientA and clientB via owner API with passkey step-up.
	const pgRelayHost = "relay.example.nz:21116"
	const pgRelayKey = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+="
	pgKeySum := sha256.Sum256([]byte(pgRelayKey))
	pgKeyHex := hex.EncodeToString(pgKeySum[:])
	for _, cid := range []string{clientA.ID, clientB.ID} {
		stepRec := doReq(ownerCookie, ownerCSRF, http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionRemoteRelayUpdate,
			"payload": map[string]any{
				"client_id":               cid,
				"relay_host":              pgRelayHost,
				"relay_public_key_sha256": pgKeyHex,
			},
		})
		if stepRec.Code != http.StatusOK {
			t.Fatalf("stepup/begin relay for %s: got %d (%s)", cid, stepRec.Code, stepRec.Body.String())
		}
		var stepOut struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		_ = json.Unmarshal(stepRec.Body.Bytes(), &stepOut)
		rec := doReq(ownerCookie, ownerCSRF, http.MethodPut, "/api/v1/clients/"+cid+"/remote/relay", map[string]any{
			"relay_host":       pgRelayHost,
			"relay_public_key": pgRelayKey,
			"stepup": &auth.ActionStepUpProof{
				StepUpID:  stepOut.StepUpID,
				Assertion: ownerKey.assert(t, stepOut.Challenge, rp),
			},
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("configure relay for %s: got %d (%s)", cid, rec.Code, rec.Body.String())
		}
	}

	// 1. Unattended mode refused without remote_unattended_allowed setting (even with step-up).
	proofWithoutSetting := mintRemoteStepUp(clientA.ID, devA, "unattended")
	rec := doReq(ownerCookie, ownerCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/remote/sessions", map[string]any{
		"device_id": devA,
		"mode":      "unattended",
		"stepup":    proofWithoutSetting,
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unattended without setting: expected 403, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Enable remote_unattended_allowed on clientA via PATCH /api/v1/clients/{clientID}.
	rec = doReq(ownerCookie, ownerCSRF, http.MethodPatch, "/api/v1/clients/"+clientA.ID, map[string]any{
		"remote_unattended_allowed": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("enable remote_unattended_allowed: got %d (%s)", rec.Code, rec.Body.String())
	}

	// 2. Unattended mode refused for non-MSP admin (client_admin) even when setting is enabled.
	rec = doReq(caCookie, caCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/remote/sessions", map[string]any{
		"device_id": devA,
		"mode":      "unattended",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unattended by client_admin: expected 403, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 3. Unattended mode requires passkey step-up when setting is enabled.
	rec = doReq(ownerCookie, ownerCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/remote/sessions", map[string]any{
		"device_id": devA,
		"mode":      "unattended",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unattended without step-up: expected 403, got %d (%s)", rec.Code, rec.Body.String())
	}
	var errBody map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &errBody)
	if errBody["error"] != "step_up_required" {
		t.Fatalf("unattended without step-up: expected step_up_required, got %v", errBody)
	}

	// 4. Unattended mode succeeds with MSP admin + setting + passkey step-up.
	proofA := mintRemoteStepUp(clientA.ID, devA, "unattended")
	rec = doReq(ownerCookie, ownerCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/remote/sessions", map[string]any{
		"device_id": devA,
		"mode":      "unattended",
		"stepup":    proofA,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("unattended with step-up: expected 201, got %d (%s)", rec.Code, rec.Body.String())
	}
	var sessUnattended RemoteSession
	if err := json.Unmarshal(rec.Body.Bytes(), &sessUnattended); err != nil {
		t.Fatalf("decode unattended session: %v", err)
	}
	if sessUnattended.ID == "" || sessUnattended.Mode != "unattended" || sessUnattended.TenantID != clientA.ID || sessUnattended.DeviceID != devA {
		t.Fatalf("unexpected unattended session: %+v", sessUnattended)
	}

	// 5. Attended mode requires passkey step-up (device.remote_session).
	rec = doReq(ownerCookie, ownerCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/remote/sessions", map[string]any{
		"device_id": devA,
		"mode":      "attended",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("attended without step-up: expected 403, got %d (%s)", rec.Code, rec.Body.String())
	}
	proofAttended := mintRemoteStepUp(clientA.ID, devA, "attended")
	rec = doReq(ownerCookie, ownerCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/remote/sessions", map[string]any{
		"device_id": devA,
		"mode":      "attended",
		"stepup":    proofAttended,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("attended with step-up: expected 201, got %d (%s)", rec.Code, rec.Body.String())
	}
	var sessAttended RemoteSession
	if err := json.Unmarshal(rec.Body.Bytes(), &sessAttended); err != nil {
		t.Fatalf("decode attended session: %v", err)
	}

	// 6. End session + list history.
	rec = doReq(ownerCookie, ownerCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/remote/sessions/"+sessUnattended.ID+"/end", map[string]any{
		"end_reason": "support_complete",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("end session: expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	var ended RemoteSession
	if err := json.Unmarshal(rec.Body.Bytes(), &ended); err != nil {
		t.Fatalf("decode ended session: %v", err)
	}
	if ended.EndedAt == nil || ended.EndReason != "support_complete" {
		t.Fatalf("expected ended_at and end_reason, got %+v", ended)
	}

	rec = doReq(caCookie, caCSRF, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/remote/sessions", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list sessions: expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Sessions []RemoteSession `json:"sessions"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list sessions: %v", err)
	}
	if len(listResp.Sessions) != 2 {
		t.Fatalf("expected 2 sessions for clientA, got %d", len(listResp.Sessions))
	}

	// 7. Audit log entries for start and end.
	audits, err := pg.ListAudit(asClient(ctx, clientA.ID), AuditQuery{ClientID: clientA.ID, Limit: 50})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	startCount, endCount := 0, 0
	for _, a := range audits {
		switch a.Action {
		case "remote.session.start":
			startCount++
		case "remote.session.end":
			endCount++
		}
	}
	if startCount < 2 || endCount < 1 {
		t.Fatalf("expected >=2 remote.session.start and >=1 remote.session.end audit rows, got start=%d end=%d", startCount, endCount)
	}

	// 8. Cross-client isolation (HTTP + PostgreSQL RLS).
	// Create a session on clientB as MSP owner.
	proofB := mintRemoteStepUp(clientB.ID, devB, "attended")
	rec = doReq(ownerCookie, ownerCSRF, http.MethodPost, "/api/v1/clients/"+clientB.ID+"/remote/sessions", map[string]any{
		"device_id": devB,
		"mode":      "attended",
		"stepup":    proofB,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create session B: expected 201, got %d (%s)", rec.Code, rec.Body.String())
	}
	var sessB RemoteSession
	_ = json.Unmarshal(rec.Body.Bytes(), &sessB)

	// Client A admin cannot list, create, or end on Client B.
	rec = doReq(caCookie, caCSRF, http.MethodGet, "/api/v1/clients/"+clientB.ID+"/remote/sessions", nil)
	if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
		t.Fatalf("cross-client list: expected 403/404, got %d", rec.Code)
	}
	rec = doReq(caCookie, caCSRF, http.MethodPost, "/api/v1/clients/"+clientB.ID+"/remote/sessions/"+sessB.ID+"/end", nil)
	if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
		t.Fatalf("cross-client end: expected 403/404, got %d", rec.Code)
	}
	// Owner cannot start a session on Client A referencing Client B's device.
	proofCross := mintRemoteStepUp(clientA.ID, devB, "attended")
	rec = doReq(ownerCookie, ownerCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/remote/sessions", map[string]any{
		"device_id": devB,
		"mode":      "attended",
		"stepup":    proofCross,
	})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-client device reference: expected 404, got %d (%s)", rec.Code, rec.Body.String())
	}
	// Owner cannot end Client B's session via Client A's URL.
	rec = doReq(ownerCookie, ownerCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/remote/sessions/"+sessB.ID+"/end", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-client session end via clientA URL: expected 404, got %d", rec.Code)
	}

	// Direct PostgreSQL RLS check: querying remote_sessions under clientA's tenant context sees 0 rows for clientB.
	var crossCount int
	err = pg.DB.InTenants(ctx, []string{clientA.ID}, false, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM remote_sessions WHERE tenant_id = $1::uuid`, clientB.ID).Scan(&crossCount)
	})
	if err != nil {
		t.Fatalf("RLS query: %v", err)
	}
	if crossCount != 0 {
		t.Fatalf("RLS isolation breach: clientA saw %d rows from clientB", crossCount)
	}
}

func TestPgRemoteOTPLocksAfterFiveWrongGuesses(t *testing.T) {
	pg := newPg(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	client, err := pg.CreateClient(asMSP(ctx), Client{Name: "Remote OTP Lock Client", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	t.Cleanup(func() {
		_ = pg.DB.InInstallation(context.Background(), false, false, func(tx pgx.Tx) error {
			_, _ = tx.Exec(context.Background(), `DELETE FROM tenants WHERE id = $1::uuid`, client.ID)
			return nil
		})
	})
	dev, _ := newUUIDv4()
	if err := pg.CreateDevice(asClient(ctx, client.ID), serverenroll.NewDevice{
		TenantID:  client.ID,
		DeviceID:  dev,
		Status:    "active",
		Serial:    "remote-otp-lock-serial",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(time.Hour),
		Hostname:  "HOST-LOCK",
	}); err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	cctx := asClient(ctx, client.ID)
	if err := pg.SetDeviceRemoteOTP(cctx, client.ID, dev, "482910", now.Add(10*time.Minute)); err != nil {
		t.Fatalf("SetDeviceRemoteOTP: %v", err)
	}
	for i := 0; i < 5; i++ {
		ok, err := pg.VerifyAndConsumeDeviceRemoteOTP(cctx, client.ID, dev, "000000", now)
		if err != nil || ok {
			t.Fatalf("wrong guess %d: ok=%v err=%v", i, ok, err)
		}
	}
	ok, err := pg.VerifyAndConsumeDeviceRemoteOTP(cctx, client.ID, dev, "482910", now)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if ok {
		t.Fatal("correct password accepted after 5 wrong guesses; lockout missing")
	}
}
