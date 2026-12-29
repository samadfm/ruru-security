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

// TestClientScopedAdminGets403OnTeamInviteAndRoleChange verifies that a client
// scoped admin of Client A receives 403 on the team invite route for another
// client and on the client user role change route for another client's user,
// while the same actions on Client A succeed. It fails if the canInvite tenant
// check in CreateInvite or the tenant/role checks guarding team invite and role
// change are removed: the cross-tenant invite would then return 201 and the
// cross-tenant role change would return 200 instead of 403.
func TestClientScopedAdminGets403OnTeamInviteAndRoleChange(t *testing.T) {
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

	// Owner creates Client A and Client B.
	ownerKey := newAPITestKey(t, "team-scope-owner")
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

	// Client admin invited to and accepting Client A only. The admin holds no
	// role on Client B, so every Client B request must be rejected.
	tok, _, err := authSvc.CreateInvite(ctx, owner.ID, "admina@clienta.test", auth.RoleClientAdmin, []string{clientA.ID})
	if err != nil {
		t.Fatal(err)
	}
	chID, ch, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4200")
	if err != nil {
		t.Fatal(err)
	}
	adminAKey := newAPITestKey(t, "admina@clienta.test")
	admA, err := authSvc.AcceptInvite(ctx, chID, tok, "Admin A", "AdminStrongPass!9876",
		adminAKey.register(t, base64.RawURLEncoding.EncodeToString(ch), rp))
	if err != nil {
		t.Fatal(err)
	}
	tok, sess, err := authSvc.RotateSession(ctx, admA.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatal(err)
	}
	cookieA := &http.Cookie{Name: auth.SessionCookieName, Value: tok}
	csrfA := auth.CSRFTokenForSession(sess)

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

	// 1. Client A admin inviting a user to Client B gets 403. A valid step-up
	// proof is supplied, so the 403 comes from the canInvite tenant scoping in
	// CreateInvite (client admins may only invite within Clients they administer),
	// not from a missing step-up.
	invBProof := mintStepUp(StepUpActionTeamInvite, map[string]any{
		"email":      "user-b@clientb.test",
		"role":       "viewer",
		"tenant_ids": []string{clientB.ID},
	}, adminAKey, cookieA, csrfA)
	if rec := doReq(http.MethodPost, "/api/v1/team/invites", map[string]any{
		"email":      "user-b@clientb.test",
		"role":       "viewer",
		"tenant_ids": []string{clientB.ID},
		"stepup":     invBProof,
	}, cookieA, csrfA); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant team invite to Client B = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// 2. Same admin inviting a user to Client A gets 201. Contrast with step 1
	// proves the session and step-up work, so the 403 above is from tenant scoping.
	invAProof := mintStepUp(StepUpActionTeamInvite, map[string]any{
		"email":      "user-a@clienta.test",
		"role":       "viewer",
		"tenant_ids": []string{clientA.ID},
	}, adminAKey, cookieA, csrfA)
	rec := doReq(http.MethodPost, "/api/v1/team/invites", map[string]any{
		"email":      "user-a@clienta.test",
		"role":       "viewer",
		"tenant_ids": []string{clientA.ID},
		"stepup":     invAProof,
	}, cookieA, csrfA)
	if rec.Code != http.StatusCreated {
		t.Fatalf("own-client team invite to Client A = %d, want 201: %s", rec.Code, rec.Body.String())
	}

	// 3. Owner creates a viewer user in each client so the role change route has
	// a target user in both Client A and Client B.
	userB, err := authSvc.CreateClientUser(ctx, owner.ID, clientB.ID, "viewer-b@clientb.test", "Viewer B", auth.RoleViewer, true, "UniqueClientPass!2026#B")
	if err != nil {
		t.Fatal(err)
	}
	userA, err := authSvc.CreateClientUser(ctx, owner.ID, clientA.ID, "viewer-a@clienta.test", "Viewer A", auth.RoleViewer, true, "UniqueClientPass!2026#A")
	if err != nil {
		t.Fatal(err)
	}

	// 4. Client A admin changing Client B user's role gets 403. The withClient
	// tenant scope guard on the route rejects the call before the handler runs.
	roleBProof := mintStepUp(StepUpActionTeamRoleChange, map[string]any{
		"target_admin_id": userB.ID,
		"role":            "client_admin",
		"tenant_ids":      []string{clientB.ID},
	}, adminAKey, cookieA, csrfA)
	if rec := doReq(http.MethodPatch, "/api/v1/clients/"+clientB.ID+"/users/"+userB.ID+"/role", map[string]any{
		"role":   "client_admin",
		"stepup": roleBProof,
	}, cookieA, csrfA); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant role change on Client B user = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// 5. Same admin changing Client A user's role gets 200. Contrast with step 4
	// proves the session and step-up work, so the 403 above is from tenant scoping.
	roleAProof := mintStepUp(StepUpActionTeamRoleChange, map[string]any{
		"target_admin_id": userA.ID,
		"role":            "client_admin",
		"tenant_ids":      []string{clientA.ID},
	}, adminAKey, cookieA, csrfA)
	rec = doReq(http.MethodPatch, "/api/v1/clients/"+clientA.ID+"/users/"+userA.ID+"/role", map[string]any{
		"role":   "client_admin",
		"stepup": roleAProof,
	}, cookieA, csrfA)
	if rec.Code != http.StatusOK {
		t.Fatalf("own-client role change on Client A user = %d, want 200: %s", rec.Code, rec.Body.String())
	}
}
