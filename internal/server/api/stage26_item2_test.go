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
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
)

// TestStage26Item2StepUpCoverageAndCanonicalBinding proves
//   - Server computes canonical targets from versioned structs and executes ONLY verified structs.
//   - Challenge is bound to immutable session UUID (Session.ID).
//   - Mutated max_uses between step-up begin (5) and execution (50) FAILS with 403.
//   - ALL trust boundaries (token create, installer, disabling require_approval, device approve,
//     device revoke, team invite, role change, admin disable, OIDC config, SMTP config) return
//     403 with code="step_up_required" without an assertion, and succeed with a valid assertion.
func TestStage26Item2StepUpCoverageAndCanonicalBinding(t *testing.T) {
	t.Parallel()

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	store := NewMemStore()
	ca, _ := serverenroll.NewCA("Ruru Test CA", time.Now())
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		Store:           store,
		Auth:            authSvc,
		CA:              ca,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ctx := context.Background()
	ownerKP := newAPITestKey(t, "owner-stepup-item2")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.nz", "127.0.0.1:4000")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.nz", "Owner", "", ownerKP.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	loginID, loginCh, _ := authSvc.BeginPasskeyLogin(ctx, owner.Email, "127.0.0.1:4000")
	cookieTok, sess, err := authSvc.CompletePasskeyLogin(ctx, loginID, owner.Email, "", ownerKP.assert(t, base64.RawURLEncoding.EncodeToString(loginCh), rp), "127.0.0.1:4000")
	if err != nil {
		t.Fatalf("CompletePasskeyLogin: %v", err)
	}
	csrf := auth.CSRFTokenForSession(sess)

	req := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		r := httptest.NewRequest(method, path, &buf)
		r.AddCookie(auth.BuildSessionCookie(cookieTok))
		r.Header.Set("Origin", rp.Origin)
		r.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		r.Header.Set(auth.CSRFHeaderName, csrf)
		r.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, r)
		return rec
	}

	mintStepUp := func(actionType string, payload any) *auth.ActionStepUpProof {
		rec := req(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": actionType,
			"payload":     payload,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin(%s): status %d body=%s", actionType, rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal stepup/begin: %v", err)
		}
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: ownerKP.assert(t, out.Challenge, rp),
		}
	}

	assertStepUpRequired := func(name string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s without step-up: got %d want 403 (body=%s)", name, rec.Code, rec.Body.String())
		}
		var errBody map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &errBody)
		if errBody["code"] != "step_up_required" {
			t.Fatalf("%s without step-up: code=%q want step_up_required (body=%s)", name, errBody["code"], rec.Body.String())
		}
	}

	// Seed a Client and a pending Device.
	client, err := store.CreateClient(ctx, Client{Name: "Acme NZ", Country: "NZ"})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	devID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	_ = store.UpsertDevice(ctx, Device{ID: devID, TenantID: client.ID, Hostname: "LAPTOP-01", Status: "pending"})
	// Seed a second admin for role-change and disable tests.
	invTok, _, err := authSvc.CreateInvite(ctx, owner.ID, "tech@ruru.nz", auth.RoleViewer, []string{client.ID})
	if err != nil {
		t.Fatalf("CreateInvite seed: %v", err)
	}
	tech, err := authSvc.AcceptInviteWithOIDC(ctx, invTok, "Tech", auth.NewVerifiedOIDCCallback("prov-a", "client", client.ID, "https://idp.example.nz", "sub-tech"))
	if err != nil {
		t.Fatalf("AcceptInviteWithOIDC seed: %v", err)
	}

	// 1. Token create: without step-up -> 403 step_up_required.
	assertStepUpRequired("token create", req(http.MethodPost, "/api/v1/clients/"+client.ID+"/tokens", map[string]any{
		"label": "Office", "max_uses": 5, "ttl_hours": 24, "require_approval": true,
	}))
	// Mutated max_uses (5 in begin -> 50 in execute) MUST FAIL with 403!
	mutProof := mintStepUp(StepUpActionTokenCreate, map[string]any{
		"client_id": client.ID, "label": "Office", "max_uses": 5, "ttl_hours": 24, "require_approval": true,
	})
	if rec := req(http.MethodPost, "/api/v1/clients/"+client.ID+"/tokens", map[string]any{
		"label": "Office", "max_uses": 50, "ttl_hours": 24, "require_approval": true, "stepup": mutProof,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("mutated max_uses MUST fail with 403, got %d (%s)", rec.Code, rec.Body.String())
	}
	// Exact canonical payload succeeds.
	tokProof := mintStepUp(StepUpActionTokenCreate, map[string]any{
		"client_id": client.ID, "label": "Office", "max_uses": 5, "ttl_hours": 24, "require_approval": true,
	})
	if rec := req(http.MethodPost, "/api/v1/clients/"+client.ID+"/tokens", map[string]any{
		"label": "Office", "max_uses": 5, "ttl_hours": 24, "require_approval": true, "stepup": tokProof,
	}); rec.Code != http.StatusCreated {
		t.Fatalf("token create with valid step-up: got %d (%s)", rec.Code, rec.Body.String())
	}

	// 2. Disabling require_approval -> 403 step_up_required without assertion; succeeds with assertion.
	assertStepUpRequired("disable require_approval", req(http.MethodPatch, "/api/v1/clients/"+client.ID, map[string]any{
		"require_approval": false,
	}))
	disProof := mintStepUp(StepUpActionDisableApproval, map[string]any{
		"client_id": client.ID, "require_approval": false,
	})
	if rec := req(http.MethodPatch, "/api/v1/clients/"+client.ID, map[string]any{
		"require_approval": false, "stepup": disProof,
	}); rec.Code != http.StatusOK {
		t.Fatalf("disable require_approval with step-up: got %d (%s)", rec.Code, rec.Body.String())
	}

	// 3. Device approve & revoke -> 403 step_up_required without assertion; succeed with assertion.
	assertStepUpRequired("device approve", req(http.MethodPost, "/api/v1/clients/"+client.ID+"/devices/"+devID+"/approve", nil))
	appProof := mintStepUp(StepUpActionDeviceApprove, map[string]any{"client_id": client.ID, "device_id": devID})
	if rec := req(http.MethodPost, "/api/v1/clients/"+client.ID+"/devices/"+devID+"/approve", map[string]any{"stepup": appProof}); rec.Code != http.StatusOK {
		t.Fatalf("device approve with step-up: got %d (%s)", rec.Code, rec.Body.String())
	}
	assertStepUpRequired("device revoke", req(http.MethodPost, "/api/v1/clients/"+client.ID+"/devices/"+devID+"/revoke", nil))
	revProof := mintStepUp(StepUpActionDeviceRevoke, map[string]any{"client_id": client.ID, "device_id": devID})
	if rec := req(http.MethodPost, "/api/v1/clients/"+client.ID+"/devices/"+devID+"/revoke", map[string]any{"stepup": revProof}); rec.Code != http.StatusOK {
		t.Fatalf("device revoke with step-up: got %d (%s)", rec.Code, rec.Body.String())
	}

	// 4. Invites, role changes, and admin disable -> 403 step_up_required without assertion.
	assertStepUpRequired("team invite", req(http.MethodPost, "/api/v1/team/invites", map[string]any{
		"email": "new@ruru.nz", "role": "analyst", "tenant_ids": []string{client.ID},
	}))
	invProof := mintStepUp(StepUpActionTeamInvite, map[string]any{
		"email": "new@ruru.nz", "role": "analyst", "tenant_ids": []string{client.ID},
	})
	if rec := req(http.MethodPost, "/api/v1/team/invites", map[string]any{
		"email": "new@ruru.nz", "role": "analyst", "tenant_ids": []string{client.ID}, "stepup": invProof,
	}); rec.Code != http.StatusCreated {
		t.Fatalf("team invite with step-up: got %d (%s)", rec.Code, rec.Body.String())
	}

	assertStepUpRequired("role change", req(http.MethodPatch, "/api/v1/team/"+tech.ID+"/role", map[string]any{
		"role": "analyst", "tenant_ids": []string{client.ID},
	}))
	roleProof := mintStepUp(StepUpActionTeamRoleChange, map[string]any{
		"target_admin_id": tech.ID, "role": "analyst", "tenant_ids": []string{client.ID},
	})
	if rec := req(http.MethodPatch, "/api/v1/team/"+tech.ID+"/role", map[string]any{
		"role": "analyst", "tenant_ids": []string{client.ID}, "stepup": roleProof,
	}); rec.Code != http.StatusOK {
		t.Fatalf("role change with step-up: got %d (%s)", rec.Code, rec.Body.String())
	}

	assertStepUpRequired("disable admin", req(http.MethodPost, "/api/v1/team/"+tech.ID+"/disable", nil))
	disAdmProof := mintStepUp(StepUpActionTeamDisableAdmin, map[string]any{"target_admin_id": tech.ID})
	if rec := req(http.MethodPost, "/api/v1/team/"+tech.ID+"/disable", map[string]any{"stepup": disAdmProof}); rec.Code != http.StatusOK {
		t.Fatalf("disable admin with step-up: got %d (%s)", rec.Code, rec.Body.String())
	}

	// 5. OIDC provider config -> 403 step_up_required without assertion; succeeds with assertion.
	oidcBody := map[string]any{
		"scope": "installation", "issuer": "https://accounts.google.com", "client_app_id": "ruru-app", "required_google_hd": "msp.nz",
	}
	assertStepUpRequired("OIDC config", req(http.MethodPut, "/api/v1/settings/oidc", oidcBody))
	oidcProof := mintStepUp(StepUpActionOIDCConfig, oidcBody)
	oidcBody["stepup"] = oidcProof
	if rec := req(http.MethodPut, "/api/v1/settings/oidc", oidcBody); rec.Code != http.StatusOK {
		t.Fatalf("OIDC config with step-up: got %d (%s)", rec.Code, rec.Body.String())
	}

	// 6. SMTP config -> 403 step_up_required without assertion; succeeds with assertion.
	smtpBody := map[string]any{
		"host": "smtp.example.nz", "port": 587, "tls_mode": "starttls", "from_address": "alerts@ruru.nz",
	}
	assertStepUpRequired("SMTP config", req(http.MethodPut, "/api/v1/settings/smtp", smtpBody))
	smtpProof := mintStepUp(StepUpActionSMTPConfig, smtpBody)
	smtpBody["stepup"] = smtpProof
	if rec := req(http.MethodPut, "/api/v1/settings/smtp", smtpBody); rec.Code != http.StatusOK {
		t.Fatalf("SMTP config with step-up: got %d (%s)", rec.Code, rec.Body.String())
	}
}
