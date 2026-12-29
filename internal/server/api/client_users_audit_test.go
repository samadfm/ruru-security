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

// TestClientUsersAuditEvents verifies that creating a client user, changing a
// client user's role and disabling a client user each write a store-level audit
// entry with the client id, the acting admin id and the target user id. If any
// AppendAudit call is removed from the handlers, this test fails because no
// matching audit row exists.
func TestClientUsersAuditEvents(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

	memStore := NewMemStore()
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{
		RP:              rp,
		Store:           authStore,
		Now:             clock,
		BreachedChecker: auth.NewDefaultBreachedChecker(),
	})
	if err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Dependencies{
		Store:           memStore,
		Auth:            authSvc,
		Now:             clock,
		CanonicalOrigin: "https://localhost:9443",
		AllowedOrigins:  []string{"https://localhost:9443"},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Create owner and a Client Admin on Client A.
	ownerKey := newAPITestKey(t, "client-users-audit-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234",
		ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	clientA, err := memStore.CreateClient(ctx, Client{Name: "Client A", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}

	tok, _, err := authSvc.CreateInvite(ctx, owner.ID, "admina@clienta.test", auth.RoleClientAdmin, []string{clientA.ID})
	if err != nil {
		t.Fatal(err)
	}
	chID, ch, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	k := newAPITestKey(t, "admina@clienta.test")
	adm, err := authSvc.AcceptInvite(ctx, chID, tok, "Admin A", "AdminStrongPass!9876",
		k.register(t, base64.RawURLEncoding.EncodeToString(ch), rp))
	if err != nil {
		t.Fatal(err)
	}
	tok, sess, err := authSvc.RotateSession(ctx, adm.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: auth.SessionCookieName, Value: tok}
	csrf := auth.CSRFTokenForSession(sess)

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Origin", "https://localhost:9443")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		req.Header.Set(auth.CSRFHeaderName, csrf)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	mintStepUp := func(action string, payload any) *auth.ActionStepUpProof {
		rec := doReq(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": action,
			"payload":     payload,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin(%s): %d %s", action, rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: k.assert(t, out.Challenge, rp),
		}
	}

	// 1. Create a client user.
	createProof := mintStepUp(StepUpActionTeamInvite, map[string]any{
		"email":          "audituser@clienta.test",
		"role":           "viewer",
		"tenant_ids":     []string{clientA.ID},
		"console_access": true,
	})
	rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/users", map[string]any{
		"email":          "audituser@clienta.test",
		"display_name":   "Audit User",
		"role":           "viewer",
		"console_access": true,
		"password":       "UniqueAuditPass!2026#A",
		"stepup":         createProof,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create user = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	var createdResp struct {
		User auth.Admin `json:"user"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &createdResp); err != nil {
		t.Fatalf("parse create response: %v", err)
	}
	userID := createdResp.User.ID
	if userID == "" {
		t.Fatal("expected non-empty user id")
	}

	// 2. Change the user's role.
	roleProof := mintStepUp(StepUpActionTeamRoleChange, map[string]any{
		"target_admin_id": userID,
		"role":            "client_admin",
		"tenant_ids":      []string{clientA.ID},
	})
	rec = doReq(http.MethodPatch, "/api/v1/clients/"+clientA.ID+"/users/"+userID+"/role", map[string]any{
		"role":   "client_admin",
		"stepup": roleProof,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("update role = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	// 3. Disable the user.
	disableProof := mintStepUp(StepUpActionTeamDisableAdmin, map[string]any{
		"target_admin_id": userID,
	})
	rec = doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/users/"+userID+"/disable", map[string]any{
		"stepup": disableProof,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("disable user = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	// 4. Verify store-level audit entries for all three actions.
	audits, err := memStore.ListAudit(context.Background(), AuditQuery{ClientID: clientA.ID})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}

	want := []struct {
		action string
		target string
	}{
		{action: "team.client_user_created", target: userID},
		{action: "team.client_user_role_changed", target: userID},
		{action: "team.member_removed", target: userID},
	}
	for _, w := range want {
		found := false
		for _, a := range audits {
			if a.Action == w.action && a.Target == w.target {
				if a.Actor != adm.ID {
					t.Fatalf("audit actor = %q for %s, want admin id %q", a.Actor, w.action, adm.ID)
				}
				if a.ClientID != clientA.ID {
					t.Fatalf("audit client_id = %q for %s, want %q", a.ClientID, w.action, clientA.ID)
				}
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("no %s audit entry found with target %q", w.action, w.target)
		}
	}
}
