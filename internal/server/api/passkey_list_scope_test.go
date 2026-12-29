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

// TestAdminListsOnlyOwnPasskeysAndCannotDeleteAnotherAdminsPasskey proves the
// B-001 My Account passkey boundaries:
//   - GET /api/v1/account/security lists only the signed-in admin's own
//     passkeys, never another admin's credentials.
//   - DELETE /api/v1/account/passkeys/{credID} refuses to remove a credential
//     that belongs to another admin, even with a valid passkey step-up proof.
//
// The test fails if the session-scoped admin lookup is removed or replaced by
// a caller-supplied admin ID: the cross-admin list would leak another admin's
// credential ID, and the cross-admin delete would return 200 instead of 400.
// A positive control (admin lists their own keys and deletes one of their own)
// is included so the test passes while the boundaries are intact.
func TestAdminListsOnlyOwnPasskeysAndCannotDeleteAnotherAdminsPasskey(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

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

	memStore := NewMemStore()
	srv, err := NewServer(Dependencies{
		Store:           memStore,
		Auth:            authSvc,
		Now:             clock,
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// The owner exists solely to issue invites to the two client admins.
	ownerKey := newAPITestKey(t, "passkey-list-scope-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:46601")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "",
		ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}

	clientA, err := memStore.CreateClient(ctx, Client{Name: "Client A", DefaultModules: DefaultRecommendedModules()})
	if err != nil {
		t.Fatal(err)
	}

	// createClientAdmin invites a client admin to Client A and registers one
	// passkey for them during invite acceptance.
	createClientAdmin := func(email, name, ip string, key *apiTestKey) *auth.Admin {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, auth.RoleClientAdmin, []string{clientA.ID})
		if err != nil {
			t.Fatalf("CreateInvite(%s): %v", email, err)
		}
		chID, ch, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, ip)
		if err != nil {
			t.Fatalf("BeginInviteAcceptance(%s): %v", email, err)
		}
		adm, err := authSvc.AcceptInvite(ctx, chID, tok, name, "",
			key.register(t, base64.RawURLEncoding.EncodeToString(ch), rp))
		if err != nil {
			t.Fatalf("AcceptInvite(%s): %v", email, err)
		}
		return adm
	}

	adminAKey := newAPITestKey(t, "passkey-list-scope-admin-a-1")
	adminA := createClientAdmin("admina@clienta.test", "Admin A", "127.0.0.1:46602", adminAKey)
	adminBKey := newAPITestKey(t, "passkey-list-scope-admin-b")
	adminB := createClientAdmin("adminb@clienta.test", "Admin B", "127.0.0.1:46603", adminBKey)

	// signIn completes passkey login and returns the session cookie + CSRF token.
	signIn := func(email, ip string, key *apiTestKey) (*http.Cookie, string) {
		t.Helper()
		lID, lCh, _ := authSvc.BeginPasskeyLogin(ctx, email, ip)
		cookieTok, sess, err := authSvc.CompletePasskeyLogin(ctx, lID, email, "",
			key.assert(t, base64.RawURLEncoding.EncodeToString(lCh), rp), ip)
		if err != nil {
			t.Fatalf("CompletePasskeyLogin(%s): %v", email, err)
		}
		return auth.BuildSessionCookie(cookieTok), auth.CSRFTokenForSession(sess)
	}

	cookieA, csrfA := signIn(adminA.Email, "127.0.0.1:46604", adminAKey)
	cookieB, _ := signIn(adminB.Email, "127.0.0.1:46605", adminBKey)

	doReq := func(method, path string, body any, ck *http.Cookie, csrf string) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Origin", rp.Origin)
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

	// takeSession extracts the rotated session cookie and CSRF token from a
	// mutating response (credential changes rotate both).
	takeSession := func(rec *httptest.ResponseRecorder) (*http.Cookie, string) {
		t.Helper()
		var ck *http.Cookie
		for _, c := range rec.Result().Cookies() {
			if c.Name == auth.SessionCookieName && c.Value != "" {
				ck = &http.Cookie{Name: auth.SessionCookieName, Value: c.Value}
			}
		}
		return ck, rec.Header().Get(auth.CSRFHeaderName)
	}

	listOwnPasskeys := func(ck *http.Cookie) []string {
		t.Helper()
		rec := doReq(http.MethodGet, "/api/v1/account/security", nil, ck, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /account/security: %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			Security struct {
				Passkeys []struct {
					CredentialID string `json:"credential_id"`
				} `json:"passkeys"`
			} `json:"security"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode /account/security: %v", err)
		}
		ids := make([]string, 0, len(out.Security.Passkeys))
		for _, k := range out.Security.Passkeys {
			ids = append(ids, k.CredentialID)
		}
		return ids
	}

	assertList := func(ck *http.Cookie, want ...string) {
		t.Helper()
		got := listOwnPasskeys(ck)
		if len(got) != len(want) {
			t.Fatalf("passkey list = %v, want %v", got, want)
		}
		for _, id := range want {
			found := false
			for _, g := range got {
				if g == id {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("passkey list = %v, missing %v", got, id)
			}
		}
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
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: key.assert(t, out.Challenge, rp),
		}
	}

	credA1 := base64.RawURLEncoding.EncodeToString(adminAKey.credID)
	credB := base64.RawURLEncoding.EncodeToString(adminBKey.credID)

	// 1. Admin A lists only their own passkey; admin B's credential is not visible.
	assertList(cookieA, credA1)
	assertList(cookieB, credB)

	// 2. Admin A adds a second passkey so removing one of their own is allowed
	// (the last remaining credential can never be removed).
	pkBeg := doReq(http.MethodPost, "/api/v1/account/passkeys/begin", nil, cookieA, csrfA)
	if pkBeg.Code != http.StatusOK {
		t.Fatalf("passkeys/begin: %d %s", pkBeg.Code, pkBeg.Body.String())
	}
	var pkBegOut struct {
		ChallengeID string `json:"challenge_id"`
		Challenge   string `json:"challenge"`
	}
	if err := json.Unmarshal(pkBeg.Body.Bytes(), &pkBegOut); err != nil {
		t.Fatal(err)
	}
	adminAKey2 := newAPITestKey(t, "passkey-list-scope-admin-a-2")
	pkComp := doReq(http.MethodPost, "/api/v1/account/passkeys/complete", map[string]any{
		"challenge_id": pkBegOut.ChallengeID,
		"registration": adminAKey2.register(t, pkBegOut.Challenge, rp),
	}, cookieA, csrfA)
	if pkComp.Code != http.StatusCreated {
		t.Fatalf("passkeys/complete: %d %s", pkComp.Code, pkComp.Body.String())
	}
	cookieA, csrfA = takeSession(pkComp)
	credA2 := base64.RawURLEncoding.EncodeToString(adminAKey2.credID)

	assertList(cookieA, credA1, credA2)
	assertList(cookieB, credB)

	// 3. Admin A attempts to delete admin B's passkey with a valid step-up
	// proof from admin A's own second passkey. The credential belongs to
	// another admin, so the deletion must be refused.
	crossProof := mintStepUp(StepUpActionRemoveCredential, map[string]any{
		"admin_id":      adminA.ID,
		"kind":          "passkey",
		"credential_id": credB,
	}, adminAKey2, cookieA, csrfA)
	if rec := doReq(http.MethodDelete, "/api/v1/account/passkeys/"+credB, map[string]any{"stepup": crossProof}, cookieA, csrfA); rec.Code != http.StatusBadRequest {
		t.Fatalf("delete admin B's passkey = %d, want 400: %s", rec.Code, rec.Body.String())
	}

	// 4. Admin B still has their passkey: it was not deleted by admin A.
	assertList(cookieB, credB)

	// 5. Positive control: admin A deletes one of their own passkeys with a
	// valid step-up proof. Own credential deletion succeeds (200) when it is
	// not the last credential.
	ownProof := mintStepUp(StepUpActionRemoveCredential, map[string]any{
		"admin_id":      adminA.ID,
		"kind":          "passkey",
		"credential_id": credA1,
	}, adminAKey2, cookieA, csrfA)
	delRec := doReq(http.MethodDelete, "/api/v1/account/passkeys/"+credA1, map[string]any{"stepup": ownProof}, cookieA, csrfA)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete own passkey = %d, want 200: %s", delRec.Code, delRec.Body.String())
	}
	cookieA, _ = takeSession(delRec)

	// 6. Admin A now lists only the remaining own passkey.
	assertList(cookieA, credA2)
	assertList(cookieB, credB)
}
