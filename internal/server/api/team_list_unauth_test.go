// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestTeamListUnauthenticatedReturns401 proves that GET
// /api/v1/team without a session cookie is rejected
// with 401 Unauthorized. The route is registered with withSession
// (router.go:684), so removing that middleware would make this test fail.
func TestTeamListUnauthenticatedReturns401(t *testing.T) {
	t.Parallel()
	srv, _, _ := newTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/team", nil)
	req.RemoteAddr = "127.0.0.1"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/team without session: expected 401, got %d %s", rec.Code, rec.Body.String())
	}
}
