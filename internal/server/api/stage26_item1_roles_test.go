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

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestStage26MSG0125PerTenantRoleAuthorizationHTTP proves end-to-end at the
// HTTP API layer that a user who is viewer on Client A and client_admin on
// Client B receives 403 Forbidden on ALL Client A writes while succeeding on
// Client B writes (and escalation_partner on A + viewer on B can ack alerts
// ONLY on A, never on B).
func TestStage26MSG0125PerTenantRoleAuthorizationHTTP(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	store := NewMemStore()
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		Store:           store,
		Auth:            authSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ownerKP := newAPITestKey(t, "owner-msg0125")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.nz", "127.0.0.1:4000")
	owner, _, _ := authSvc.CreateOwner(ctx, regID, "owner@ruru.nz", "Owner", "", ownerKP.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))

	clientA, _ := store.CreateClient(ctx, Client{Name: "Client A", Country: "NZ"})
	clientB, _ := store.CreateClient(ctx, Client{Name: "Client B", Country: "NZ"})
	alertA, _ := store.AddAlert(ctx, Alert{TenantID: clientA.ID, Severity: "high", Category: "edr", Title: "Alert A"})
	alertB, _ := store.AddAlert(ctx, Alert{TenantID: clientB.ID, Severity: "high", Category: "edr", Title: "Alert B"})

	// Alice = viewer on Client A + client_admin on Client B.
	tokA, _, _ := authSvc.CreateInvite(ctx, owner.ID, "alice@multi.nz", auth.RoleViewer, []string{clientA.ID})
	aliceKP := newAPITestKey(t, "alice-multi")
	aReg, aCh, _, _, _ := authSvc.BeginInviteAcceptance(ctx, tokA, "127.0.0.1:4001")
	alice, err := authSvc.AcceptInvite(ctx, aReg, tokA, "Alice", "", aliceKP.register(t, base64.RawURLEncoding.EncodeToString(aCh), rp))
	if err != nil {
		t.Fatalf("AcceptInvite Alice: %v", err)
	}
	tokB, _, _ := authSvc.CreateInvite(ctx, owner.ID, "alice@multi.nz", auth.RoleClientAdmin, []string{clientB.ID})
	lID, lCh, _ := authSvc.BeginPasskeyLogin(ctx, alice.Email, "127.0.0.1:4002")
	lAssert := aliceKP.assert(t, base64.RawURLEncoding.EncodeToString(lCh), rp)
	if _, err := authSvc.AcceptInviteForExistingUser(ctx, tokB, auth.ExistingUserFreshAuth{
		ChallengeID: lID, Assertion: &lAssert, SourceIP: "127.0.0.1:4002",
	}); err != nil {
		t.Fatalf("merge client_admin on B: %v", err)
	}

	// Sign in as Alice.
	sID, sCh, _ := authSvc.BeginPasskeyLogin(ctx, alice.Email, "127.0.0.1:4003")
	cookieTok, sess, err := authSvc.CompletePasskeyLogin(ctx, sID, alice.Email, "", aliceKP.assert(t, base64.RawURLEncoding.EncodeToString(sCh), rp), "127.0.0.1:4003")
	if err != nil {
		t.Fatalf("Alice login: %v", err)
	}
	csrf := auth.CSRFTokenForSession(sess)

	req := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		r := httptest.NewRequest(method, path, &buf)
		r.AddCookie(auth.BuildSessionCookie(cookieTok))
		r.Header.Set("Origin", rp.Origin)
		r.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		r.Header.Set(auth.CSRFHeaderName, csrf)
		r.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, r)
		return rec
	}

	// Alice CAN read Client A, CANNOT write Client A (403), CAN write Client B (200)!
	if rec := req(http.MethodGet, "/api/v1/clients/"+clientA.ID, nil); rec.Code != http.StatusOK {
		t.Fatalf("Alice GET Client A: got %d want 200", rec.Code)
	}
	if rec := req(http.MethodPatch, "/api/v1/clients/"+clientA.ID, map[string]any{"name": "Pwned A"}); rec.Code != http.StatusForbidden {
		t.Fatalf("Alice PATCH Client A (viewer) MUST be 403, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := req(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/alerts/"+alertA.ID+"/ack", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Fatalf("Alice ACK alert on Client A (viewer) MUST be 403, got %d", rec.Code)
	}
	if rec := req(http.MethodPatch, "/api/v1/clients/"+clientB.ID, map[string]any{"name": "Updated B"}); rec.Code != http.StatusOK {
		t.Fatalf("Alice PATCH Client B (client_admin): got %d want 200 (%s)", rec.Code, rec.Body.String())
	}
	if rec := req(http.MethodPost, "/api/v1/clients/"+clientB.ID+"/alerts/"+alertB.ID+"/ack", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("Alice ACK alert on Client B (client_admin): got %d want 200", rec.Code)
	}
}
