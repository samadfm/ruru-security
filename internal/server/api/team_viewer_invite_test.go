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

// TestTeamInviteViewer403 verifies that a viewer (read-only role) receives HTTP
// 403 when inviting a team member, even with a valid passkey step-up proof.
// The viewer holds RoleViewer on Client A, so canInvite in CreateInvite rejects
// the invite before any store write. The test asserts the status code only.
//
// Without the canInvite role check, the viewer's invite would reach the store
// and return 201, so this test fails if that role check is removed.
func TestTeamInviteViewer403(t *testing.T) {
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

	// Owner creates Client A.
	ownerKey := newAPITestKey(t, "team-viewer-invite-owner")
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

	// accept creates a session cookie and CSRF token for an admin invited to
	// Client A with the given role.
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

	inviteBody := map[string]any{
		"email":      "new.member@clienta.test",
		"role":       "viewer",
		"tenant_ids": []string{clientA.ID},
	}

	// The step-up proof targets Client A, which the viewer holds only as a
	// viewer, so step-up succeeds and the 403 comes from the viewer role check
	// in canInvite, not from a missing or rejected step-up.
	viewerProof := mintStepUp(StepUpActionTeamInvite, inviteBody, viewerAKey, cookieV, csrfV)
	body := map[string]any{
		"email":      "new.member@clienta.test",
		"role":       "viewer",
		"tenant_ids": []string{clientA.ID},
		"stepup":     viewerProof,
	}
	if rec := doReq(http.MethodPost, "/api/v1/team/invites", body, cookieV, csrfV); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer team invite = %d, want 403: %s", rec.Code, rec.Body.String())
	}
}
