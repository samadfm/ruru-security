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

// TestClientScopedAdminGets403OnOtherClientUsers verifies that a client scoped
// admin of Client A receives 403 when listing or creating Client B's users,
// while the same calls on Client A succeed. The test fails if the tenant scoping
// in the withClient router middleware, ListClientUsers, or CreateClientUser is
// removed: the cross-tenant list would then return 200 with Client B's rows,
// and the cross-tenant create would return 201 for a Client B user.
func TestClientScopedAdminGets403OnOtherClientUsers(t *testing.T) {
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
	ownerKey := newAPITestKey(t, "client-users-scope-owner")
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

	// Client Admin invited to and accepting Client A only. The admin holds no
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

	// 1. Client A admin listing Client B's users gets 403.
	if rec := doReq(http.MethodGet, "/api/v1/clients/"+clientB.ID+"/users", nil, cookieA, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant list Client B users = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// 2. Same admin listing Client A's users gets 200. This contrast proves the
	// session and Client A work, so the 403 above comes from the tenant check.
	listRec := doReq(http.MethodGet, "/api/v1/clients/"+clientA.ID+"/users", nil, cookieA, "")
	if listRec.Code != http.StatusOK {
		t.Fatalf("list Client A users = %d, want 200: %s", listRec.Code, listRec.Body.String())
	}

	// 3. Client A admin creating a user in Client B gets 403. A valid step-up
	// proof is supplied, so the 403 comes from the tenant check on the target
	// client, not from a missing or rejected step-up.
	createProof := mintStepUp(StepUpActionTeamInvite, map[string]any{
		"email":          "newuser@clientb.test",
		"role":           "viewer",
		"tenant_ids":     []string{clientB.ID},
		"console_access": true,
	}, adminAKey, cookieA, csrfA)
	if rec := doReq(http.MethodPost, "/api/v1/clients/"+clientB.ID+"/users", map[string]any{
		"email":          "newuser@clientb.test",
		"display_name":   "New User",
		"role":           "viewer",
		"console_access": true,
		"password":       "UniqueClientPass!2026#B",
		"stepup":         createProof,
	}, cookieA, csrfA); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant create Client B user = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// 4. Same admin creating a user in Client A gets 201. Contrast with step 3.
	clientAProof := mintStepUp(StepUpActionTeamInvite, map[string]any{
		"email":          "viewer1@clienta.test",
		"role":           "viewer",
		"tenant_ids":     []string{clientA.ID},
		"console_access": true,
	}, adminAKey, cookieA, csrfA)
	rec := doReq(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/users", map[string]any{
		"email":          "viewer1@clienta.test",
		"display_name":   "Viewer One",
		"role":           "viewer",
		"console_access": true,
		"password":       "UniqueClientPass!2026#A",
		"stepup":         clientAProof,
	}, cookieA, csrfA)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create Client A user = %d, want 201: %s", rec.Code, rec.Body.String())
	}
}
