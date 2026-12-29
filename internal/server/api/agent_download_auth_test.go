// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestAgentDownloadAuthUnauthenticatedGets401 verifies that unauthenticated
// callers receive 401 on every console-only download route. It fails if any
// download route is accidentally registered pre-auth or if the session
// middleware is bypassed.
func TestAgentDownloadAuthUnauthenticatedGets401(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}

	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: auth.NewMemStore(), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Dependencies{
		CanonicalOrigin: rp.Origin,
		AllowedOrigins:  []string{rp.Origin},
		Store:           NewMemStore(),
		Auth:            authSvc,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	clientID := "11111111-1111-4111-8111-111111111111"
	requestID := "22222222-2222-4222-8222-222222222222"
	snapshotID := "33333333-3333-4333-8333-333333333333"

	downloadRoutes := []string{
		"/api/v1/support-bundle",
		"/api/v1/clients/" + clientID + "/ruru-setup.exe",
		"/api/v1/clients/" + clientID + "/data-export/" + requestID + "/download",
		"/api/v1/clients/" + clientID + "/reports/monthly/snapshots/" + snapshotID + "/json",
		"/api/v1/clients/" + clientID + "/reports/monthly/snapshots/" + snapshotID + "/delivery",
		"/api/v1/branding/msp/logo",
		"/api/v1/clients/" + clientID + "/branding/logo",
	}

	for _, path := range downloadRoutes {
		t.Run(strings.TrimPrefix(path, "/api/v1/"), func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Header.Set("Origin", rp.Origin)
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)

			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("GET %s without session = %d, want 401: %s", path, rec.Code, rec.Body.String())
			}
		})
	}
}
