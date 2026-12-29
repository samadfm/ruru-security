// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestClientSiteCreateRouteRejectsMalformedJSONBody verifies that an
// authenticated Owner posting a body that is not valid JSON to the client site
// create route gets HTTP 400 through the mounted route
// POST /api/v1/clients/{clientID}/sites (router.go:928), including the
// withSession and withClient middleware. handleCreateClientSite decodes the
// body with decodeJSONStrict before validating or touching the store, so
// invalid JSON is rejected with 400 before any role, tenant or store check.
// If the strict decode or its BadRequest mapping is removed from
// handleCreateClientSite, malformed bodies are no longer rejected at the route
// and this test fails. Only the HTTP status code is asserted, never the
// message text.
func TestClientSiteCreateRouteRejectsMalformedJSONBody(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{
		RP:              rp,
		Store:           authStore,
		Now:             func() time.Time { return time.Date(2026, 12, 1, 21, 0, 0, 0, time.UTC) },
		BreachedChecker: auth.NewDefaultBreachedChecker(),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	memStore := NewMemStore()
	srv, err := NewServer(Dependencies{
		Store:           memStore,
		Auth:            authSvc,
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	h := srv.Handler()

	// Installation owner (MSP scope), so the withClient guard on the route
	// passes for the created client.
	ownerKey := newAPITestKey(t, "client-site-create-malformed-json-owner")
	regID, regCh, err := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration: %v", err)
	}
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234",
		ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}

	client, err := memStore.CreateClient(ctx, Client{Name: "Malformed JSON Client"})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}

	ownerCookie, ownerSess, err := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	if err != nil {
		t.Fatalf("RotateSession: %v", err)
	}
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+client.ID+"/sites", strings.NewReader("{not valid json"))
	req.AddCookie(auth.BuildSessionCookie(ownerCookie))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, ownerCSRF)
	req.Header.Set("Content-Type", "application/json")

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/v1/clients/%s/sites with malformed JSON: expected 400, got %d", client.ID, rec.Code)
	}
}
