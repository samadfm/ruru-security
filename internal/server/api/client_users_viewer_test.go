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

// TestClientViewerGets403OnCreateAndRoleChange verifies that a viewer scoped to
// Client A receives 403 when creating a Client A user and when changing a
// Client A user's role, while the same calls by a Client Admin on Client A
// succeed. The test fails if the ClientAdmin role requirement in
// CreateClientUser or UpdateClientUserRole is removed: the viewer's requests
// would then return 201 or 200 instead of 403.
func TestClientViewerGets403OnCreateAndRoleChange(t *testing.T) {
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

	// Create owner and Client A.
	ownerKey := newAPITestKey(t, "client-viewer-owner")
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

	// acceptClientAdmin and acceptViewer create a session cookie and CSRF token
	// for an admin invited to Client A with the given role.
	accept := func(email, name string, role auth.Role) (*auth.Admin, *apiTestKey, *http.Cookie, string) {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, role, []string{clientA.ID})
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

	_, adminAKey, cookieA, csrfA := accept("admina@clienta.test", "Admin A", auth.RoleClientAdmin)
	viewerA, viewerAKey, cookieV, csrfV := accept("viewera@clienta.test", "Viewer A", auth.RoleViewer)

	if r, ok := viewerA.RoleForTenant(clientA.ID); !ok || r != auth.RoleViewer {
		t.Fatalf("viewer role on Client A = %v, want %v", r, auth.RoleViewer)
	}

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

	// A Client Admin creating a viewer on Client A works (201). This contrast
	// proves Client A and the session work, so a viewer 403 comes from the role
	// check, not from a broken setup.
	adminCreateProof := mintStepUp(StepUpActionTeamInvite, map[string]any{
		"email":          "target@clienta.test",
		"role":           "viewer",
		"tenant_ids":     []string{clientA.ID},
		"console_access": true,
	}, adminAKey, cookieA, csrfA)
	rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/users", map[string]any{
		"email":          "target@clienta.test",
		"display_name":   "Target User",
		"role":           "viewer",
		"console_access": true,
		"password":       "UniqueClientPass!2026#C",
		"stepup":         adminCreateProof,
	}, cookieA, csrfA)
	if rec.Code != http.StatusCreated {
		t.Fatalf("admin create user = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	var createdResp struct {
		User auth.Admin `json:"user"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &createdResp)
	targetID := createdResp.User.ID

	// A Client Admin changing the target user's role works (200).
	adminRoleProof := mintStepUp(StepUpActionTeamRoleChange, map[string]any{
		"target_admin_id": targetID, "role": "client_admin", "tenant_ids": []string{clientA.ID},
	}, adminAKey, cookieA, csrfA)
	if rec := doReq(http.MethodPatch, "/api/v1/clients/"+clientA.ID+"/users/"+targetID+"/role", map[string]any{
		"role": "client_admin", "stepup": adminRoleProof,
	}, cookieA, csrfA); rec.Code != http.StatusOK {
		t.Fatalf("admin role change = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	// 1. Viewer creating a user on Client A gets 403 even with a valid step-up
	// proof. The proof targets Client A, so the 403 comes from the viewer role
	// check on create, not from a missing or rejected step-up.
	viewerCreateProof := mintStepUp(StepUpActionTeamInvite, map[string]any{
		"email":          "viewer-create@clienta.test",
		"role":           "viewer",
		"tenant_ids":     []string{clientA.ID},
		"console_access": true,
	}, viewerAKey, cookieV, csrfV)
	if rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/users", map[string]any{
		"email":          "viewer-create@clienta.test",
		"display_name":   "Viewer Create",
		"role":           "viewer",
		"console_access": true,
		"password":       "UniqueClientPass!2026#D",
		"stepup":         viewerCreateProof,
	}, cookieV, csrfV); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer create user = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// 2. Viewer changing the target user's role gets 403 even with a valid
	// step-up proof. The proof targets Client A, so the 403 comes from the
	// viewer role check on role change.
	viewerRoleProof := mintStepUp(StepUpActionTeamRoleChange, map[string]any{
		"target_admin_id": targetID, "role": "viewer", "tenant_ids": []string{clientA.ID},
	}, viewerAKey, cookieV, csrfV)
	if rec := doReq(http.MethodPatch, "/api/v1/clients/"+clientA.ID+"/users/"+targetID+"/role", map[string]any{
		"role": "viewer", "stepup": viewerRoleProof,
	}, cookieV, csrfV); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer role change = %d, want 403: %s", rec.Code, rec.Body.String())
	}
}
