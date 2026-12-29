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

// TestClientScopedAdminGets403OnOtherClientInstallCode verifies that a client
// scoped admin of Client A receives HTTP 403 when creating an install code for
// Client B, while the same call on Client A returns 201.
//
// The route POST /api/v1/clients/{clientID}/install-codes is mounted behind
// withSession and withClient (RequireClientScope) at router.go:925, which
// rejects a caller whose session is not scoped to the requested tenant before
// handleCreateInstallCode runs. handleCreateInstallCode also calls
// requireWriteRole, which rejects a caller who holds no write role on the
// target client. The test fails if either tenant guard is removed: POST on
// Client B would then reach the handler and mint an enrollment token plus
// short code bound to Client B for a client admin who holds no role there.
func TestClientScopedAdminGets403OnOtherClientInstallCode(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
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

	// Installation owner (MSP scope) creates Client A and Client B.
	ownerKey := newAPITestKey(t, "install-code-scope-owner")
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

	// Client Admin invited to Client A only. The admin holds no role on Client
	// B, so creating an install code for Client B must be rejected.
	mintSession := func(email, name string) (*http.Cookie, string, *apiTestKey) {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, auth.RoleClientAdmin, []string{clientA.ID})
		if err != nil {
			t.Fatalf("CreateInvite(%s): %v", email, err)
		}
		key := newAPITestKey(t, "key-"+email)
		rID, rCh, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4210")
		if err != nil {
			t.Fatalf("BeginInviteAcceptance(%s): %v", email, err)
		}
		adm, err := authSvc.AcceptInvite(ctx, rID, tok, name, "AdminStrongPass!9876",
			key.register(t, base64.RawURLEncoding.EncodeToString(rCh), rp))
		if err != nil {
			t.Fatalf("AcceptInvite(%s): %v", email, err)
		}
		ck, sess, err := authSvc.RotateSession(ctx, adm.ID, "", "", "127.0.0.1:4210", false)
		if err != nil {
			t.Fatalf("RotateSession(%s): %v", email, err)
		}
		return &http.Cookie{Name: auth.SessionCookieName, Value: ck}, auth.CSRFTokenForSession(sess), key
	}
	aCookie, aCSRF, adminAKey := mintSession("admin-a@clienta.test", "Admin A")

	doReq := func(cookie *http.Cookie, csrf, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatalf("encode body: %v", err)
			}
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(cookie)
		req.Header.Set("Origin", rp.Origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		if csrf != "" {
			req.Header.Set(auth.CSRFHeaderName, csrf)
		}
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	mintStepUp := func(payload any, ck *http.Cookie, csrf string) *auth.ActionStepUpProof {
		t.Helper()
		rec := doReq(ck, csrf, http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": StepUpActionTokenCreate,
			"payload":     payload,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin(%s): %d %s", StepUpActionTokenCreate, rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("parse stepup/begin: %v", err)
		}
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: adminAKey.assert(t, out.Challenge, rp),
		}
	}

	// 1. Client A admin creating an install code for Client B gets 403. No
	//    step-up proof is supplied: the withClient tenant scope guard rejects
	//    before the handler runs, so the 403 comes from the tenant check, not
	//    from a missing or rejected step-up.
	if rec := doReq(aCookie, aCSRF, http.MethodPost, "/api/v1/clients/"+clientB.ID+"/install-codes", map[string]any{
		"label":            "Windows installer",
		"kind":             "windows",
		"max_uses":         1,
		"ttl_hours":        24,
		"require_approval": false,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("create install code for other client = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// 2. Same admin creating an install code on Client A gets 201. A valid
	//    step-up proof is supplied, so the 201 proves the session and Client A
	//    work, and the 403 in step 1 comes from the tenant scope check.
	proof := mintStepUp(map[string]any{
		"client_id":        clientA.ID,
		"label":            "Windows installer",
		"max_uses":         1,
		"ttl_hours":        24,
		"require_approval": false,
	}, aCookie, aCSRF)
	rec := doReq(aCookie, aCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/install-codes", map[string]any{
		"label":            "Windows installer",
		"kind":             "windows",
		"max_uses":         1,
		"ttl_hours":        24,
		"require_approval": false,
		"stepup":           proof,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create install code on own client = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID       string `json:"id"`
		ClientID string `json:"client_id"`
		Code     string `json:"code"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("parse install code response: %v", err)
	}
	if created.ClientID != clientA.ID || created.Code == "" {
		t.Fatalf("install code bound to wrong client or missing code: %+v", created)
	}
}
