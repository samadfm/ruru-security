// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestVulnerabilitiesListUnauthenticatedReturns401 proves that GET
// /api/v1/clients/{clientID}/cves without a session cookie is rejected with
// 401 Unauthorized. The route is registered with withSession (router.go:866),
// so removing that middleware would make this test fail.
func TestVulnerabilitiesListUnauthenticatedReturns401(t *testing.T) {
	t.Parallel()
	srv, _, _ := newTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/clients/vulnerabilities-list-unauth-client/cves", nil)
	req.RemoteAddr = "127.0.0.1"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/clients/{clientID}/cves without session: expected 401, got %d %s", rec.Code, rec.Body.String())
	}
}
