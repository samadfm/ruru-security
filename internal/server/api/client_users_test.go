// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

type testAuditSink struct {
	events []auth.AuditEvent
}

func (s *testAuditSink) RecordAuthEvent(_ context.Context, ev auth.AuditEvent) {
	s.events = append(s.events, ev)
}

func TestClientLocalUsersCRUDPasswordPolicyAuditAndTenantIsolation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

	memStore := NewMemStore()
	authStore := auth.NewMemStore()
	auditSink := &testAuditSink{}
	authSvc, err := auth.NewService(auth.Config{
		RP:              rp,
		Store:           authStore,
		Now:             clock,
		BreachedChecker: auth.NewDefaultBreachedChecker(),
		Audit:           auditSink,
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

	// Create owner and two clients (Client A and Client B).
	ownerKey := newAPITestKey(t, "client-users-owner")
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
	clientB, err := memStore.CreateClient(ctx, Client{Name: "Client B", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}

	// Invite and accept a Client Admin on Client A, and a Client Admin on Client B.
	acceptClientAdmin := func(email, name, clientID string) (*auth.Admin, *apiTestKey, *http.Cookie, string) {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, auth.RoleClientAdmin, []string{clientID})
		if err != nil {
			t.Fatal(err)
		}
		chID, ch, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4200")
		if err != nil {
			t.Fatal(err)
		}
		k := newAPITestKey(t, email)
		adm, err := authSvc.AcceptInvite(ctx, chID, tok, name, "AdminStrongPass!9876",
			k.register(t, base64.RawURLEncoding.EncodeToString(ch), rp))
		if err != nil {
			t.Fatal(err)
		}
		tok, sess, err := authSvc.RotateSession(ctx, adm.ID, "", "", "127.0.0.1:4200", false)
		if err != nil {
			t.Fatal(err)
		}
		return adm, k, &http.Cookie{Name: auth.SessionCookieName, Value: tok}, auth.CSRFTokenForSession(sess)
	}

	_, adminAKey, cookieA, csrfA := acceptClientAdmin("admina@clienta.test", "Admin A", clientA.ID)
	_, _, cookieB, csrfB := acceptClientAdmin("adminb@clientb.test", "Admin B", clientB.ID)

	doReq := func(method, path string, body any, ck *http.Cookie, csrf string) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Origin", "https://localhost:9443")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		req.Header.Set("Content-Type", "application/json")
		if ck != nil {
			req.AddCookie(ck)
		}
		if csrf != "" {
			req.Header.Set(auth.CSRFHeaderName, csrf)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	mintStepUp := func(action string, payload any, key *apiTestKey, ck *http.Cookie, csrf string) *auth.ActionStepUpProof {
		t.Helper()
		rec := doReq(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": action,
			"payload":     payload,
		}, ck, csrf)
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
			Assertion: key.assert(t, out.Challenge, rp),
		}
	}

	// 1. Password policy and offline breach check are enforced when console_access=true.
	shortProof := mintStepUp(StepUpActionTeamInvite, map[string]any{
		"email": "viewer1@clienta.test", "role": "viewer", "tenant_ids": []string{clientA.ID}, "console_access": true,
	}, adminAKey, cookieA, csrfA)
	if rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/users", map[string]any{
		"email": "viewer1@clienta.test", "display_name": "Viewer One", "role": "viewer",
		"console_access": true, "password": "short", "stepup": shortProof,
	}, cookieA, csrfA); rec.Code != http.StatusBadRequest {
		t.Fatalf("short password status = %d, want 400: %s", rec.Code, rec.Body.String())
	}

	breachedProof := mintStepUp(StepUpActionTeamInvite, map[string]any{
		"email": "viewer1@clienta.test", "role": "viewer", "tenant_ids": []string{clientA.ID}, "console_access": true,
	}, adminAKey, cookieA, csrfA)
	if rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/users", map[string]any{
		"email": "viewer1@clienta.test", "display_name": "Viewer One", "role": "viewer",
		"console_access": true, "password": "Password1234!", "stepup": breachedProof,
	}, cookieA, csrfA); rec.Code != http.StatusBadRequest {
		t.Fatalf("breached password status = %d, want 400: %s", rec.Code, rec.Body.String())
	}

	// 2. Create user with console_access=true and valid strong password.
	createProof := mintStepUp(StepUpActionTeamInvite, map[string]any{
		"email": "viewer1@clienta.test", "role": "viewer", "tenant_ids": []string{clientA.ID}, "console_access": true,
	}, adminAKey, cookieA, csrfA)
	rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/users", map[string]any{
		"email": "viewer1@clienta.test", "display_name": "Viewer One", "role": "viewer",
		"console_access": true, "password": "UniqueClientPass!2026#A", "stepup": createProof,
	}, cookieA, csrfA)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create user console=true: %d %s", rec.Code, rec.Body.String())
	}
	var createdResp struct {
		User auth.Admin `json:"user"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &createdResp)
	if createdResp.User.Disabled {
		t.Fatal("user with console_access=true must not be disabled")
	}

	// 3. Create user with console_access=false (no password required, created disabled).
	noConsoleProof := mintStepUp(StepUpActionTeamInvite, map[string]any{
		"email": "noconsole@clienta.test", "role": "viewer", "tenant_ids": []string{clientA.ID}, "console_access": false,
	}, adminAKey, cookieA, csrfA)
	rec = doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/users", map[string]any{
		"email": "noconsole@clienta.test", "display_name": "No Console", "role": "viewer",
		"console_access": false, "stepup": noConsoleProof,
	}, cookieA, csrfA)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create user console=false: %d %s", rec.Code, rec.Body.String())
	}
	var noConsoleResp struct {
		User auth.Admin `json:"user"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &noConsoleResp)
	if !noConsoleResp.User.Disabled {
		t.Fatal("user with console_access=false must be created disabled")
	}

	// 3b. Step-up proof binds console_access so it cannot be tampered with after proof.
	tamperFalseProof := mintStepUp(StepUpActionTeamInvite, map[string]any{
		"email": "tamper1@clienta.test", "role": "viewer", "tenant_ids": []string{clientA.ID}, "console_access": false,
	}, adminAKey, cookieA, csrfA)
	if rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/users", map[string]any{
		"email": "tamper1@clienta.test", "display_name": "Tamper One", "role": "viewer",
		"console_access": true, "password": "UniqueClientPass!2026#B", "stepup": tamperFalseProof,
	}, cookieA, csrfA); rec.Code != http.StatusForbidden {
		t.Fatalf("console_access false->true tamper status = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	tamperTrueProof := mintStepUp(StepUpActionTeamInvite, map[string]any{
		"email": "tamper2@clienta.test", "role": "viewer", "tenant_ids": []string{clientA.ID}, "console_access": true,
	}, adminAKey, cookieA, csrfA)
	if rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/users", map[string]any{
		"email": "tamper2@clienta.test", "display_name": "Tamper Two", "role": "viewer",
		"console_access": false, "stepup": tamperTrueProof,
	}, cookieA, csrfA); rec.Code != http.StatusForbidden {
		t.Fatalf("console_access true->false tamper status = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// 4. List users on Client A: sees Admin A, Viewer One, No Console; never sees Admin B.
	listRec := doReq(http.MethodGet, "/api/v1/clients/"+clientA.ID+"/users", nil, cookieA, "")
	if listRec.Code != http.StatusOK {
		t.Fatalf("list Client A users: %d %s", listRec.Code, listRec.Body.String())
	}
	var listA struct {
		Users []auth.Admin `json:"users"`
	}
	_ = json.Unmarshal(listRec.Body.Bytes(), &listA)
	if len(listA.Users) != 3 {
		t.Fatalf("Client A user count = %d, want 3", len(listA.Users))
	}
	for _, u := range listA.Users {
		if u.Email == "adminb@clientb.test" {
			t.Fatal("tenant isolation failure: Client A saw Client B admin")
		}
	}

	// 5. Tenant isolation: Client B admin cannot list, create, update role, or disable Client A users.
	if rec := doReq(http.MethodGet, "/api/v1/clients/"+clientA.ID+"/users", nil, cookieB, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant list = %d, want 403", rec.Code)
	}
	if rec := doReq(http.MethodPatch, "/api/v1/clients/"+clientA.ID+"/users/"+createdResp.User.ID+"/role", map[string]any{
		"role": "client_admin",
	}, cookieB, csrfB); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant role update = %d, want 403", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/users/"+createdResp.User.ID+"/disable", map[string]any{},
		cookieB, csrfB); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant disable = %d, want 403", rec.Code)
	}

	// 6. Client Admin cannot assign an MSP or owner role.
	mspRoleProof := mintStepUp(StepUpActionTeamRoleChange, map[string]any{
		"target_admin_id": createdResp.User.ID, "role": "msp_admin", "tenant_ids": []string{clientA.ID},
	}, adminAKey, cookieA, csrfA)
	if rec := doReq(http.MethodPatch, "/api/v1/clients/"+clientA.ID+"/users/"+createdResp.User.ID+"/role", map[string]any{
		"role": "msp_admin", "stepup": mspRoleProof,
	}, cookieA, csrfA); rec.Code != http.StatusForbidden {
		t.Fatalf("privilege escalation role = %d, want 403", rec.Code)
	}

	// 7. Update role (viewer -> client_admin) and disable user with step-up.
	roleProof := mintStepUp(StepUpActionTeamRoleChange, map[string]any{
		"target_admin_id": createdResp.User.ID, "role": "client_admin", "tenant_ids": []string{clientA.ID},
	}, adminAKey, cookieA, csrfA)
	if rec := doReq(http.MethodPatch, "/api/v1/clients/"+clientA.ID+"/users/"+createdResp.User.ID+"/role", map[string]any{
		"role": "client_admin", "stepup": roleProof,
	}, cookieA, csrfA); rec.Code != http.StatusOK {
		t.Fatalf("update role = %d: %s", rec.Code, rec.Body.String())
	}

	disableProof := mintStepUp(StepUpActionTeamDisableAdmin, map[string]any{
		"target_admin_id": createdResp.User.ID,
	}, adminAKey, cookieA, csrfA)
	if rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/users/"+createdResp.User.ID+"/disable", map[string]any{
		"stepup": disableProof,
	}, cookieA, csrfA); rec.Code != http.StatusOK {
		t.Fatalf("disable user = %d: %s", rec.Code, rec.Body.String())
	}

	// 8. Client Admin can revoke invite for Client A, but NOT for Client B.
	_, invA, err := authSvc.CreateInvite(ctx, owner.ID, "invA@clienta.test", auth.RoleViewer, []string{clientA.ID})
	if err != nil {
		t.Fatal(err)
	}
	_, invB, err := authSvc.CreateInvite(ctx, owner.ID, "invB@clientb.test", auth.RoleViewer, []string{clientB.ID})
	if err != nil {
		t.Fatal(err)
	}
	if rec := doReq(http.MethodDelete, "/api/v1/team/invites/"+invB.ID, nil, cookieA, csrfA); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant invite revoke = %d, want 403", rec.Code)
	}
	if rec := doReq(http.MethodDelete, "/api/v1/team/invites/"+invA.ID, nil, cookieA, csrfA); rec.Code != http.StatusOK {
		t.Fatalf("same-tenant invite revoke = %d: %s", rec.Code, rec.Body.String())
	}

	// 9. Verify audit events were emitted.
	wantActions := map[string]bool{
		"auth.client_user_created": false,
		"auth.role_changed":        false,
		"auth.admin_disabled":      false,
		"auth.invite_revoked":      false,
	}
	for _, ev := range auditSink.events {
		if _, ok := wantActions[ev.Action]; ok && ev.Outcome == "success" {
			wantActions[ev.Action] = true
		}
	}
	for act, seen := range wantActions {
		if !seen {
			t.Fatalf("missing audit event %q", act)
		}
	}
}

// unexpectedErrorStore wraps auth.MemStore but fails CreateClientUser with an
// unexpected error, simulating a database failure the API must not leak to the client.
type unexpectedErrorStore struct {
	*auth.MemStore
	err error
}

func (s *unexpectedErrorStore) CreateClientUser(_ context.Context, _ *auth.Admin, _ string, _ auth.Role) error {
	return s.err
}

func TestClientUserCreateUnexpectedErrorNotLeaked(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	unexpected := errors.New("unexpected database connection failure")

	store := NewMemStore()
	authStore := auth.NewMemStore()
	fakeStore := &unexpectedErrorStore{MemStore: authStore, err: unexpected}
	auditSink := &testAuditSink{}
	authSvc, err := auth.NewService(auth.Config{
		RP:              rp,
		Store:           fakeStore,
		Now:             clock,
		BreachedChecker: auth.NewDefaultBreachedChecker(),
		Audit:           auditSink,
	})
	if err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Dependencies{
		Store:           store,
		Auth:            authSvc,
		Now:             clock,
		CanonicalOrigin: "https://localhost:9443",
		AllowedOrigins:  []string{"https://localhost:9443"},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	ownerKey := newAPITestKey(t, "client-user-unexpected-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234",
		ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	clientA, err := store.CreateClient(ctx, Client{Name: "Client A", DefaultModules: DefaultRecommendedModules()})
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

	stepUp := mintStepUp(StepUpActionTeamInvite, map[string]any{
		"email":          "viewer@clienta.test",
		"role":           "viewer",
		"tenant_ids":     []string{clientA.ID},
		"console_access": true,
	})
	rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/users", map[string]any{
		"email":          "viewer@clienta.test",
		"display_name":   "Viewer",
		"role":           "viewer",
		"console_access": true,
		"password":       "UniqueClientPass!2026#A",
		"stepup":         stepUp,
	})

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("create client user status = %d, want 500: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), unexpected.Error()) {
		t.Fatal("response body must not leak the unexpected store error")
	}
	if !strings.Contains(rec.Body.String(), "failed to process request") {
		t.Fatalf("response body = %q, want generic failure message", rec.Body.String())
	}
}
