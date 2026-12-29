// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestWindowsUpdateListUnauthenticatedReturns401 proves that GET
// /api/v1/clients/{clientID}/updates/windows without a session cookie is
// rejected with 401 Unauthorized. The route is registered with withSession
// (router.go:881), so removing that middleware would make this test fail.
func TestWindowsUpdateListUnauthenticatedReturns401(t *testing.T) {
	t.Parallel()
	srv, _, _ := newTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/clients/windows-update-list-unauth-client/updates/windows", nil)
	req.RemoteAddr = "127.0.0.1"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/clients/{clientID}/updates/windows without session: expected 401, got %d %s", rec.Code, rec.Body.String())
	}
}
