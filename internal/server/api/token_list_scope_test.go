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

// TestEnrolmentTokenListClientANeverContainsClientBTokens verifies that the
// enrolment token list for Client A never contains Client B's tokens.
//
// GET /api/v1/clients/{clientID}/tokens (router.go:896) is mounted behind
// withSession and withClient, and handleListTokens (router.go:3654) lists
// tokens through Store.ListTokens(tenantID), so a Client A admin only ever
// sees tokens whose tenant_id matches Client A.
//
// The test fails if the withClient scope guard on the token list route is
// removed: without it, a Client A admin can list Client B's tokens (HTTP 200
// instead of 403) and Client B's token id_prefix appears in a list Client A
// is allowed to read. It also fails if ListTokens returns the wrong tenant's
// rows (Client A's response would carry Client B's id_prefix).
func TestEnrolmentTokenListClientANeverContainsClientBTokens(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

	memStore := NewMemStore()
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
	ownerKey := newAPITestKey(t, "token-list-owner")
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

	// Seed one enrolment token per client with the store helper used by the
	// create route. No production code is changed by this test-only file.
	_, tokA, err := memStore.CreateToken(ctx, clientA.ID, "Client A enrolment token", 1, 24*time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	_, tokB, err := memStore.CreateToken(ctx, clientB.ID, "Client B enrolment token", 1, 24*time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}

	// Mint a client scoped admin session for the given client.
	mintClientAdmin := func(email, name, clientID string) (string, string) {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, auth.RoleClientAdmin, []string{clientID})
		if err != nil {
			t.Fatalf("CreateInvite(%s): %v", email, err)
		}
		key := newAPITestKey(t, "key-"+email)
		regID, regCh, _, _, err := authSvc.BeginInviteAcceptance(ctx, tok, "127.0.0.1:4210")
		if err != nil {
			t.Fatalf("BeginInviteAcceptance(%s): %v", email, err)
		}
		adm, err := authSvc.AcceptInvite(ctx, regID, tok, name, "AdminStrongPass!9876",
			key.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
		if err != nil {
			t.Fatalf("AcceptInvite(%s): %v", email, err)
		}
		ck, sess, err := authSvc.RotateSession(ctx, adm.ID, "", "", "127.0.0.1:4210", false)
		if err != nil {
			t.Fatalf("RotateSession(%s): %v", email, err)
		}
		return ck, auth.CSRFTokenForSession(sess)
	}
	aCookie, aCSRF := mintClientAdmin("admin-a@clienta.test", "Admin A", clientA.ID)
	bCookie, bCSRF := mintClientAdmin("admin-b@clientb.test", "Admin B", clientB.ID)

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

	tokenPrefixes := func(rec *httptest.ResponseRecorder) []string {
		t.Helper()
		var body struct {
			Tokens []EnrollmentToken `json:"tokens"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("parse token list: %v", err)
		}
		out := make([]string, 0, len(body.Tokens))
		for _, tok := range body.Tokens {
			out = append(out, tok.IDPrefix)
		}
		return out
	}

	hasPrefix := func(prefixes []string, want string) bool {
		t.Helper()
		for _, p := range prefixes {
			if p == want {
				return true
			}
		}
		return false
	}

	// Client A admin lists its own tokens: 200, the list contains Client A's
	// token and never Client B's token.
	rec := doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/tokens", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET Client A own tokens = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	prefixes := tokenPrefixes(rec)
	if !hasPrefix(prefixes, tokA.IDPrefix) {
		t.Fatalf("Client A token list = %v, want Client A's token %q present", prefixes, tokA.IDPrefix)
	}
	if hasPrefix(prefixes, tokB.IDPrefix) {
		t.Fatalf("Client A token list = %v, must not contain Client B's token %q", prefixes, tokB.IDPrefix)
	}

	// Client A admin lists Client B's tokens: rejected at the withClient
	// tenant scope guard (HTTP 403), so Client B's tokens are never returned
	// to Client A.
	rec = doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/clients/"+clientB.ID+"/tokens", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET Client B tokens as Client A admin = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// Contrast: Client B admin lists its own tokens: 200 with Client B's
	// token, proving the session and Client B work and the Client A result
	// comes from tenant scoping, not from an empty token store.
	rec = doReq(bCookie, bCSRF, http.MethodGet, "/api/v1/clients/"+clientB.ID+"/tokens", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET Client B own tokens = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	bPrefixes := tokenPrefixes(rec)
	if !hasPrefix(bPrefixes, tokB.IDPrefix) {
		t.Fatalf("Client B token list = %v, want Client B's token %q present", bPrefixes, tokB.IDPrefix)
	}
}
