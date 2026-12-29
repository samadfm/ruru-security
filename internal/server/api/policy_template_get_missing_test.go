// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestPolicyTemplateGetMissingReturns404ForOwner asserts that GET on a policy
// template id that does not exist returns HTTP 404 for an authenticated Owner.
// The route is GET /api/v1/policy-templates/{templateID} (router.go:987),
// handled by handleGetPolicyTemplate (policy_templates.go:87), which maps
// store.ErrNotFound to http.StatusNotFound (policy_templates.go:101-103).
//
// The test fails if the ErrNotFound -> 404 mapping is removed from
// handleGetPolicyTemplate: a missing template would then fall through to the
// generic error path and return a different status. Only the status code is
// asserted, never message text.
func TestPolicyTemplateGetMissingReturns404ForOwner(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

	authStore := auth.NewMemStore()
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: authStore, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	memStore := NewMemStore()
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           memStore,
		Auth:            authSvc,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	ownerKey := newAPITestKey(t, "policy-template-get-missing-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCk, _, _ := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)

	missingTemplateID := "11111111-1111-1111-1111-111111111111"

	req := httptest.NewRequest(http.MethodGet, "/api/v1/policy-templates/"+missingTemplateID, nil)
	req.AddCookie(auth.BuildSessionCookie(ownerCk))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET missing policy template = %d, want %d: %s", rec.Code, http.StatusNotFound, rec.Body.String())
	}
}
