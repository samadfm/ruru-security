// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestLogoutUnauthenticatedDoesNotReturn200 proves that POST
// /api/v1/auth/logout without a session cookie does not return 200 with a
// session. The route is registered with withSession (router.go:669), so
// removing that middleware would let handleLogout return 200 and make this
// test fail.
func TestLogoutUnauthenticatedDoesNotReturn200(t *testing.T) {
	t.Parallel()
	srv, _, _ := newTestServer(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	req.RemoteAddr = "127.0.0.1"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code == http.StatusOK {
		t.Fatalf("POST /api/v1/auth/logout without session: expected not 200, got %d", rec.Code)
	}
}
