// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestDeviceRevokeUnauthenticatedReturns401 proves that POST
// /api/v1/clients/{clientID}/devices/{deviceID}/revoke without a session
// cookie is rejected with 401 Unauthorized. The route is registered with
// withSession (router.go:949), so removing that middleware would make this
// test fail. The Origin, Sec-Fetch-Site and X-Ruru-Request headers satisfy
// the pre-auth request validation (B-005) so the request reaches session
// auth instead of being rejected earlier with 403.
func TestDeviceRevokeUnauthenticatedReturns401(t *testing.T) {
	t.Parallel()
	srv, _, _ := newTestServer(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/device-delete-unauth-client/devices/device-delete-unauth-1/revoke", nil)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://localhost:9443")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.RemoteAddr = "127.0.0.1"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST /api/v1/clients/{clientID}/devices/{deviceID}/revoke without session: expected 401, got %d %s", rec.Code, rec.Body.String())
	}
}
