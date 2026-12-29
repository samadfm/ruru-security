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
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

type remoteRelayTestStore struct {
	*MemStore
	overrides map[string]map[string]bool
}

func (s *remoteRelayTestStore) ListClientFeatureOverrides(_ context.Context, tenantID string) (map[string]bool, error) {
	if m, ok := s.overrides[tenantID]; ok {
		out := make(map[string]bool, len(m))
		for k, v := range m {
			out[k] = v
		}
		return out, nil
	}
	return map[string]bool{}, nil
}

func (s *remoteRelayTestStore) SetClientFeatureOverride(_ context.Context, tenantID, flag string, enabled bool, _ string) error {
	if s.overrides == nil {
		s.overrides = make(map[string]map[string]bool)
	}
	if s.overrides[tenantID] == nil {
		s.overrides[tenantID] = make(map[string]bool)
	}
	s.overrides[tenantID][flag] = enabled
	return nil
}

func setupRemoteRelayTestEnv(t *testing.T) (*Server, *remoteRelayTestStore, *auth.Service, *auth.MemStore, approval.RelyingParty) {
	t.Helper()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	mem := &remoteRelayTestStore{MemStore: NewMemStore()}
	authStore := auth.NewMemStore()
	now := time.Now().UTC().Truncate(time.Second)
	authSvc, err := auth.NewService(auth.Config{
		RP:    rp,
		Store: authStore,
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("auth.NewService: %v", err)
	}
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           mem,
		Auth:            authSvc,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv, mem, authSvc, authStore, rp
}

func doAuthedJSONReq(t *testing.T, srv *Server, rp approval.RelyingParty, cookie, csrf, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.RemoteAddr = "198.51.100.10:44321"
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

func registerTestAdminWithPasskey(t *testing.T, authSvc *auth.Service, rp approval.RelyingParty, email string, role auth.Role, tenantIDs []string, ownerID string) (admin *auth.Admin, key *apiTestKey, cookie, csrf string) {
	t.Helper()
	ctx := context.Background()
	key = newAPITestKey(t, email)
	if role == auth.RoleOwner {
		regID, ch, err := authSvc.BeginPasskeyRegistration(ctx, email, "127.0.0.1:4200")
		if err != nil {
			t.Fatalf("BeginPasskeyRegistration: %v", err)
		}
		adm, _, err := authSvc.CreateOwner(ctx, regID, email, "Owner", "OwnerStrongPass!1234",
			key.register(t, base64.RawURLEncoding.EncodeToString(ch), rp))
		if err != nil {
			t.Fatalf("CreateOwner: %v", err)
		}
		admin = adm
	} else {
		inv, _, err := authSvc.CreateInvite(ctx, ownerID, email, role, tenantIDs)
		if err != nil {
			t.Fatalf("CreateInvite(%s): %v", role, err)
		}
		regID, ch, _, _, err := authSvc.BeginInviteAcceptance(ctx, inv, "127.0.0.1:4200")
		if err != nil {
			t.Fatalf("BeginInviteAcceptance: %v", err)
		}
		adm, err := authSvc.AcceptInvite(ctx, regID, inv, email, "MemberStrongPass!1234",
			key.register(t, base64.RawURLEncoding.EncodeToString(ch), rp))
		if err != nil {
			t.Fatalf("AcceptInvite: %v", err)
		}
		admin = adm
	}
	c, sess, err := authSvc.RotateSession(ctx, admin.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatalf("RotateSession: %v", err)
	}
	return admin, key, c, auth.CSRFTokenForSession(sess)
}

func mintRemoteSessionStepUp(t *testing.T, srv *Server, rp approval.RelyingParty, key *apiTestKey, cookie, csrf, clientID, deviceID, mode string) *auth.ActionStepUpProof {
	t.Helper()
	rec := doAuthedJSONReq(t, srv, rp, cookie, csrf, http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
		"action_type": StepUpActionDeviceRemoteSession,
		"payload": map[string]any{
			"client_id": clientID,
			"device_id": deviceID,
			"mode":      mode,
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("stepup/begin returned %d: %s", rec.Code, rec.Body.String())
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
		Assertion: key.assert(t, out.Challenge, rp),
	}
}

func mintRemoteRelayUpdateStepUp(t *testing.T, srv *Server, rp approval.RelyingParty, key *apiTestKey, cookie, csrf, clientID, relayHost, relayPubKey string) *auth.ActionStepUpProof {
	t.Helper()
	sum := sha256.Sum256([]byte(strings.TrimSpace(relayPubKey)))
	rec := doAuthedJSONReq(t, srv, rp, cookie, csrf, http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
		"action_type": StepUpActionRemoteRelayUpdate,
		"payload": map[string]any{
			"client_id":               clientID,
			"relay_host":              strings.TrimSpace(relayHost),
			"relay_public_key_sha256": hex.EncodeToString(sum[:]),
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("stepup/begin remote.relay.update returned %d: %s", rec.Code, rec.Body.String())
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
		Assertion: key.assert(t, out.Challenge, rp),
	}
}

func TestRemoteRelayRoleChecksValidationAndSessionGating(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv, mem, authSvc, _, rp := setupRemoteRelayTestEnv(t)

	owner, ownerKey, ownerCookie, ownerCSRF := registerTestAdminWithPasskey(t, authSvc, rp, "owner-relay@ruru.local", auth.RoleOwner, nil, "")
	clientA, err := mem.CreateClient(ctx, Client{Name: "Relay Client A"})
	if err != nil {
		t.Fatalf("CreateClient A: %v", err)
	}
	clientB, err := mem.CreateClient(ctx, Client{Name: "Relay Client B"})
	if err != nil {
		t.Fatalf("CreateClient B: %v", err)
	}
	devA := "22222222-2222-4222-8222-222222222201"
	if err := mem.UpsertDevice(ctx, Device{
		ID:              devA,
		TenantID:        clientA.ID,
		Hostname:        "WORKSTATION-01",
		OSName:          "Windows 11",
		Status:          "active",
		Online:          true,
		RemoteDesktopID: "123456789",
	}); err != nil {
		t.Fatalf("UpsertDevice: %v", err)
	}

	_, mspAdminKey, mspAdminCookie, mspAdminCSRF := registerTestAdminWithPasskey(t, authSvc, rp, "msp-admin-relay@ruru.local", auth.RoleMSPAdmin, nil, owner.ID)
	_, techKey, techCookie, techCSRF := registerTestAdminWithPasskey(t, authSvc, rp, "tech-relay@ruru.local", auth.RoleClientAdmin, []string{clientA.ID}, owner.ID)
	_, _, viewerCookie, viewerCSRF := registerTestAdminWithPasskey(t, authSvc, rp, "viewer-relay@ruru.local", auth.RoleMSPReadOnly, nil, owner.ID)

	// 1. Before configuration, GET returns configured=false.
	rec := doAuthedJSONReq(t, srv, rp, ownerCookie, ownerCSRF, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/remote/relay", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET unconfigured relay: got %d (%s)", rec.Code, rec.Body.String())
	}
	var uncfg RemoteRelaySettings
	if err := json.Unmarshal(rec.Body.Bytes(), &uncfg); err != nil {
		t.Fatalf("decode unconfigured relay: %v", err)
	}
	if uncfg.Configured {
		t.Fatalf("expected configured=false before setup, got true")
	}

	// 2. Starting a session with no relay configured is refused with 409 and creates 0 sessions.
	proof := mintRemoteSessionStepUp(t, srv, rp, ownerKey, ownerCookie, ownerCSRF, clientA.ID, devA, "attended")
	rec = doAuthedJSONReq(t, srv, rp, ownerCookie, ownerCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/remote/sessions", map[string]any{
		"device_id": devA,
		"mode":      "attended",
		"stepup":    proof,
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("session without relay: expected 409, got %d (%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(strings.ToLower(rec.Body.String()), "no remote desktop relay is configured") {
		t.Fatalf("expected honest unconfigured relay message, got %s", rec.Body.String())
	}
	if sessions, _ := mem.ListRemoteSessions(ctx, clientA.ID, devA, 10); len(sessions) != 0 {
		t.Fatalf("expected 0 sessions created when relay is unconfigured, got %d", len(sessions))
	}

	// 3. Technician and MSP ReadOnly cannot set relay settings (Owner or MSP Admin only).
	validKey := "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789+/=="
	for _, tc := range []struct {
		name, cookie, csrf string
	}{
		{"technician", techCookie, techCSRF},
		{"msp_readonly", viewerCookie, viewerCSRF},
	} {
		rec = doAuthedJSONReq(t, srv, rp, tc.cookie, tc.csrf, http.MethodPut, "/api/v1/clients/"+clientA.ID+"/remote/relay", map[string]any{
			"relay_host":       "relay.example.nz",
			"relay_public_key": validKey,
		})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s PUT relay: expected 403, got %d (%s)", tc.name, rec.Code, rec.Body.String())
		}
	}

	// 4. Invalid relay host or key rejected with 400.
	rec = doAuthedJSONReq(t, srv, rp, ownerCookie, ownerCSRF, http.MethodPut, "/api/v1/clients/"+clientA.ID+"/remote/relay", map[string]any{
		"relay_host":       "https://relay.example.nz/bad",
		"relay_public_key": validKey,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid relay host: expected 400, got %d (%s)", rec.Code, rec.Body.String())
	}
	rec = doAuthedJSONReq(t, srv, rp, ownerCookie, ownerCSRF, http.MethodPut, "/api/v1/clients/"+clientA.ID+"/remote/relay", map[string]any{
		"relay_host":       "relay.example.nz",
		"relay_public_key": "short",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid relay public key: expected 400, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 5a. MSP Admin WITHOUT passkey step-up is refused (stolen session cannot hijack relay).
	rec = doAuthedJSONReq(t, srv, rp, mspAdminCookie, mspAdminCSRF, http.MethodPut, "/api/v1/clients/"+clientA.ID+"/remote/relay", map[string]any{
		"relay_host":       "relay.example.nz:21116",
		"relay_public_key": validKey,
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("MSP admin PUT relay without step-up: expected 403, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 5b. Step-up minted for one relay host cannot be replayed to set a different relay host.
	mismatchProof := mintRemoteRelayUpdateStepUp(t, srv, rp, mspAdminKey, mspAdminCookie, mspAdminCSRF, clientA.ID, "relay.example.nz:21116", validKey)
	rec = doAuthedJSONReq(t, srv, rp, mspAdminCookie, mspAdminCSRF, http.MethodPut, "/api/v1/clients/"+clientA.ID+"/remote/relay", map[string]any{
		"relay_host":       "attacker.example.com:21116",
		"relay_public_key": validKey,
		"stepup":           mismatchProof,
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("MSP admin PUT relay with mismatched step-up host: expected 403, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 5c. MSP Admin WITH valid remote.relay.update passkey step-up succeeds; audited as remote.relay.updated.
	relayProof := mintRemoteRelayUpdateStepUp(t, srv, rp, mspAdminKey, mspAdminCookie, mspAdminCSRF, clientA.ID, "relay.example.nz:21116", validKey)
	rec = doAuthedJSONReq(t, srv, rp, mspAdminCookie, mspAdminCSRF, http.MethodPut, "/api/v1/clients/"+clientA.ID+"/remote/relay", map[string]any{
		"relay_host":       "relay.example.nz:21116",
		"relay_public_key": validKey,
		"stepup":           relayProof,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("MSP admin PUT relay: expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 6. Client without remote_desktop feature is refused even with relay configured and valid step-up.
	if err := mem.SetClientFeatureOverride(ctx, clientA.ID, "remote_desktop", false, owner.ID); err != nil {
		t.Fatalf("SetClientFeatureOverride(false): %v", err)
	}
	proofDisabled := mintRemoteSessionStepUp(t, srv, rp, ownerKey, ownerCookie, ownerCSRF, clientA.ID, devA, "attended")
	rec = doAuthedJSONReq(t, srv, rp, ownerCookie, ownerCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/remote/sessions", map[string]any{
		"device_id": devA,
		"mode":      "attended",
		"stepup":    proofDisabled,
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("client without remote_desktop feature: expected 403, got %d (%s)", rec.Code, rec.Body.String())
	}
	if sessions, _ := mem.ListRemoteSessions(ctx, clientA.ID, devA, 10); len(sessions) != 0 {
		t.Fatalf("expected 0 sessions when remote_desktop is disabled, got %d", len(sessions))
	}

	// Re-enable remote_desktop feature.
	if err := mem.SetClientFeatureOverride(ctx, clientA.ID, "remote_desktop", true, owner.ID); err != nil {
		t.Fatalf("SetClientFeatureOverride(true): %v", err)
	}

	// 7. Starting a session without passkey step-up is refused with 403 step_up_required.
	rec = doAuthedJSONReq(t, srv, rp, techCookie, techCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/remote/sessions", map[string]any{
		"device_id": devA,
		"mode":      "attended",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("session without step-up: expected 403, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 8. Starting a session with device.remote_session step-up succeeds, returns RemoteDesktopID + RelayHost, and writes audit event.
	techProof := mintRemoteSessionStepUp(t, srv, rp, techKey, techCookie, techCSRF, clientA.ID, devA, "attended")
	rec = doAuthedJSONReq(t, srv, rp, techCookie, techCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/remote/sessions", map[string]any{
		"device_id": devA,
		"mode":      "attended",
		"stepup":    techProof,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("start remote session: expected 201, got %d (%s)", rec.Code, rec.Body.String())
	}
	var created RemoteSession
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created session: %v", err)
	}
	if created.RemoteDesktopID != "123456789" || created.RelayHost != "relay.example.nz:21116" {
		t.Fatalf("unexpected remote session metadata: id=%q relay=%q", created.RemoteDesktopID, created.RelayHost)
	}

	// 9. Ending the session writes remote.session.end audit event.
	rec = doAuthedJSONReq(t, srv, rp, techCookie, techCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/remote/sessions/"+created.ID+"/end", map[string]any{
		"end_reason": "support_complete",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("end session: expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 10. Cross-tenant isolation: Client A technician cannot read Client B relay settings.
	rec = doAuthedJSONReq(t, srv, rp, techCookie, techCSRF, http.MethodGet, "/api/v1/clients/"+clientB.ID+"/remote/relay", nil)
	if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant GET relay: expected 403/404, got %d", rec.Code)
	}

	// Verify audit trail contains relay update, session start, and session end.
	audits, err := mem.ListAudit(ctx, AuditQuery{ClientID: clientA.ID, Limit: 50})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	seen := map[string]bool{}
	for _, a := range audits {
		seen[a.Action] = true
	}
	for _, want := range []string{"remote.relay.updated", "remote.session.start", "remote.session.end"} {
		if !seen[want] {
			t.Fatalf("missing expected audit action %q in %+v", want, seen)
		}
	}
}
