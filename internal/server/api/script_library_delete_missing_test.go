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

// TestScriptLibraryDeleteMissingReturns404ForOwner asserts that DELETE on a
// script library id that does not exist returns HTTP 404 for an authenticated
// Owner. The route is DELETE /api/v1/script-library/{scriptID} handled by
// handleDeleteScriptLibrary (router.go:1082, scripts.go:222).
func TestScriptLibraryDeleteMissingReturns404ForOwner(t *testing.T) {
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

	ownerKey := newAPITestKey(t, "script-library-delete-missing-owner")
	regID, regCh, _ := authSvc.BeginPasskeyRegistration(ctx, "owner@ruru.local", "127.0.0.1:4200")
	owner, _, err := authSvc.CreateOwner(ctx, regID, "owner@ruru.local", "Owner", "OwnerStrongPass!1234", ownerKey.register(t, base64.RawURLEncoding.EncodeToString(regCh), rp))
	if err != nil {
		t.Fatal(err)
	}
	ownerCk, ownerSess, _ := authSvc.RotateSession(ctx, owner.ID, "", "", "127.0.0.1:4200", false)
	ownerCSRF := auth.CSRFTokenForSession(ownerSess)

	missingScriptID, err := newUUIDv4()
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/script-library/"+missingScriptID, nil)
	req.AddCookie(auth.BuildSessionCookie(ownerCk))
	req.Header.Set("Origin", rp.Origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.Header.Set(auth.CSRFHeaderName, ownerCSRF)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("DELETE missing script library = %d, want %d: %s", rec.Code, http.StatusNotFound, rec.Body.String())
	}
}
