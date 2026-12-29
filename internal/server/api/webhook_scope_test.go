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

// TestWebhookOtherClient403 verifies that a client-scoped admin of Client A
// receives HTTP 403 when listing or creating webhook notification channels on
// Client B through GET and POST /api/v1/clients/{clientID}/notification-channels.
//
// Both routes are mounted behind withSession and withClient (RequireClientScope),
// which reject a caller whose session is not scoped to the requested tenant before
// the store or the handler role check runs. The test fails if the withClient guard
// on either route is removed or bypassed: without it GET reaches the store for any
// client (200 with an empty list instead of 403) and POST reaches
// handleCreateNotificationChannel for any client once requireWriteRole passes for
// the caller (201 instead of 403).
func TestWebhookOtherClient403(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)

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
	ownerKey := newAPITestKey(t, "webhook-scope-owner")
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

	// Mint a client-scoped admin session for the given client.
	mintSession := func(email, name, clientID string) (string, string) {
		t.Helper()
		tok, _, err := authSvc.CreateInvite(ctx, owner.ID, email, auth.RoleClientAdmin, []string{clientID})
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
	aCookie, aCSRF := mintSession("admin-a@clienta.test", "Admin A", clientA.ID)

	createBody := func(name string) map[string]any {
		return map[string]any{
			"channel_type": "webhook",
			"name":         name,
			"webhook_url":  "https://example.com/webhook",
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

	// Positive control: admin of Client A can list and create on their own client.
	listA := doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/clients/"+clientA.ID+"/notification-channels", nil)
	if listA.Code != http.StatusOK {
		t.Fatalf("GET own webhook channels: expected 200, got %d: %s", listA.Code, listA.Body.String())
	}
	createA := doReq(aCookie, aCSRF, http.MethodPost, "/api/v1/clients/"+clientA.ID+"/notification-channels", createBody("Client A webhook"))
	if createA.Code != http.StatusCreated {
		t.Fatalf("POST own webhook channel: expected 201, got %d: %s", createA.Code, createA.Body.String())
	}

	// Client A admin listing Client B's webhook channels is rejected at the
	// withClient tenant scope guard: 403, store never touched.
	listB := doReq(aCookie, aCSRF, http.MethodGet, "/api/v1/clients/"+clientB.ID+"/notification-channels", nil)
	if listB.Code != http.StatusForbidden {
		t.Fatalf("GET webhook channels of other client = %d, want 403: %s", listB.Code, listB.Body.String())
	}

	// Client A admin creating a webhook channel on Client B is rejected at the
	// same guard: 403.
	createB := doReq(aCookie, aCSRF, http.MethodPost, "/api/v1/clients/"+clientB.ID+"/notification-channels", createBody("Client B webhook"))
	if createB.Code != http.StatusForbidden {
		t.Fatalf("POST webhook channel on other client = %d, want 403: %s", createB.Code, createB.Body.String())
	}
}
