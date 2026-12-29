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

// TestRolloutOtherClient403 verifies that a client-scoped admin of Client A
// receives 403 on GET and PUT /api/v1/clients/{clientID}/rollout for Client B.
//
// Both routes are mounted behind withSession and withClient (RequireClientScope),
// which reject a caller whose session is not scoped to the requested tenant before
// the store or the handler role check runs. The test fails if the withClient guard
// on either route is removed or bypassed: without it GET reaches the store for any
// client (200 with the rollout policy instead of 403) and PUT reaches
// handleSaveClientRollout for any client once requireWriteRole passes for the
// caller (200 instead of 403).
func TestRolloutOtherClient403(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{
		RP:              rp,
		Store:           authStore,
		Now:             func() time.Time { return now },
		BreachedChecker: auth.NewDefaultBreachedChecker(),
	})
	if err != nil {
		t.Fatal(err)
	}

	memStore := NewMemStore()
	srv, err := NewServer(Dependencies{
		Store:           memStore,
		Auth:            authSvc,
		Now:             func() time.Time { return now },
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Installation owner (MSP scope) creates Client A and Client B.
	ownerKey := newAPITestKey(t, "rollout-scope-owner")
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

	// Mint a client-scoped admin session for Client A only. The admin holds no
	// role on Client B, so every Client B rollout request must be rejected.
	mintSession := func(email, name string) (string, string) {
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
		return ck, auth.CSRFTokenForSession(sess)
	}
	aCookie, aCSRF := mintSession("admin-a@clienta.test", "Admin A")

	rolloutBody := func() map[string]any {
		return map[string]any{
			"mode": RolloutModeAutomatic,
		}
	}

	doReq := func(cookie, csrf string, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatalf("encode body: %v", err)
			}
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(auth.BuildSessionCookie(cookie))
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

	// Positive control: admin of Client A can read and save their own rollout
	// policy. This proves the session and Client A work, so the 403s below come
	// from the tenant scope check, not from a broken session or a missing route.
	getA := doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/rollout", nil)
	if getA.Code != http.StatusOK {
		t.Fatalf("GET own rollout: expected 200, got %d: %s", getA.Code, getA.Body.String())
	}
	putA := doReq(aCookie, aCSRF, http.MethodPut, "/api/v1/clients/"+clientA.ID+"/rollout", rolloutBody())
	if putA.Code != http.StatusOK {
		t.Fatalf("PUT own rollout: expected 200, got %d: %s", putA.Code, putA.Body.String())
	}

	// Client A admin reading Client B's rollout policy is rejected at the
	// withClient tenant scope guard: 403, store never touched.
	getB := doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/clients/"+clientB.ID+"/rollout", nil)
	if getB.Code != http.StatusForbidden {
		t.Fatalf("GET rollout of other client = %d, want 403: %s", getB.Code, getB.Body.String())
	}

	// Client A admin saving Client B's rollout policy is rejected at the same
	// guard: 403, before requireWriteRole or the store runs.
	putB := doReq(aCookie, aCSRF, http.MethodPut, "/api/v1/clients/"+clientB.ID+"/rollout", rolloutBody())
	if putB.Code != http.StatusForbidden {
		t.Fatalf("PUT rollout of other client = %d, want 403: %s", putB.Code, putB.Body.String())
	}
}
