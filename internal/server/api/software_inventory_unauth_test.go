// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestSoftwareInventoryUnauthenticatedReturns401 proves that GET
// /api/v1/clients/{clientID}/devices/{deviceID}, which returns the device
// including its software inventory, is rejected with 401 Unauthorized
// without a session cookie. The route is registered with withSession
// (router.go:944), so removing that middleware would make this test fail.
func TestSoftwareInventoryUnauthenticatedReturns401(t *testing.T) {
	t.Parallel()
	srv, _, _ := newTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/clients/software-inventory-unauth-client/devices/software-inventory-unauth-1", nil)
	req.RemoteAddr = "127.0.0.1"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/clients/{clientID}/devices/{deviceID} without session: expected 401, got %d %s", rec.Code, rec.Body.String())
	}
}
