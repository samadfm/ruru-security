// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestScriptLibraryUpdateUnauthenticatedReturns401 proves that PATCH
// /api/v1/script-library/{scriptID} without a session cookie is rejected
// with 401 Unauthorized. The route is registered with withSession
// (router.go:1081, handleUpdateScriptLibrary), so removing that middleware
// or weakening the session check would make this test fail.
func TestScriptLibraryUpdateUnauthenticatedReturns401(t *testing.T) {
	t.Parallel()
	srv, _, _ := newTestServer(t)

	scriptID := "script-library-update-unauth-1"
	req := httptest.NewRequest(http.MethodPatch, "/api/v1/script-library/"+scriptID, jsonBody(map[string]any{"name": "Renamed without session"}))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://localhost:9443")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.RemoteAddr = "127.0.0.1"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("PATCH /api/v1/script-library/%s without session: expected 401, got %d %s", scriptID, rec.Code, rec.Body.String())
	}
}
