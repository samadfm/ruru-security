// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestVaultListUnauthenticatedReturns401 proves that GET /api/v1/vault/headers
// without a session cookie is rejected with 401 Unauthorized. The route is
// registered with withSession (router.go:1109); the vault feature flag is on
// in MemStore (store.go:1146), so the session gate runs and returns 401 before
// the handler. Removing withSession from the route would make this test fail.
func TestVaultListUnauthenticatedReturns401(t *testing.T) {
	t.Parallel()
	srv, _, _ := newTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/vault/headers", nil)
	req.RemoteAddr = "127.0.0.1"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/vault/headers without session: expected 401, got %d %s", rec.Code, rec.Body.String())
	}
}
