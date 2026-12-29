// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestTokenRevokeNoSessionReturns401 proves that POST
// /api/v1/clients/{clientID}/tokens/{tokenID}/revoke without a session cookie
// is rejected with 401 Unauthorized. The route is registered with withSession
// (router.go:923), so removing that middleware would let the request reach the
// handler and this test would fail. The Origin and X-Ruru-Request headers
// satisfy the B-005 state-changing request check so the request reaches session
// auth, which must return 401.
func TestTokenRevokeNoSessionReturns401(t *testing.T) {
	t.Parallel()
	srv, _, _ := newTestServer(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/token-revoke-no-session-client/tokens/token-revoke-no-session-token/revoke", nil)
	req.RemoteAddr = "127.0.0.1"
	req.Header.Set("Origin", "https://localhost:9443")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST /api/v1/clients/{clientID}/tokens/{tokenID}/revoke without session: expected 401, got %d %s", rec.Code, rec.Body.String())
	}
}
