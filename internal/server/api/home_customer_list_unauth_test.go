// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestHomeCustomerListUnauthenticatedReturns401 proves that GET
// /api/v1/home/customers without a session cookie is rejected with
// 401 Unauthorized. The route is registered at router.go:720 behind
// withSession and withMSP, so the authentication check runs before
// handleListHomeCustomers and the handler never sees an unauthenticated
// request. Only the status code is asserted, never the message text.
func TestHomeCustomerListUnauthenticatedReturns401(t *testing.T) {
	t.Parallel()
	srv, _, _ := newTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/home/customers", nil)
	req.RemoteAddr = "127.0.0.1"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/home/customers without session: expected 401, got %d %s", rec.Code, rec.Body.String())
	}
}
