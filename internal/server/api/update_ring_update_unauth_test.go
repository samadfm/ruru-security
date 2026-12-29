// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestUpdateRingUpdateUnauthenticatedReturns401 proves that PATCH
// /api/v1/clients/{clientID}/updates/rings/{ringID} without a session cookie is
// rejected with 401 Unauthorized. The route is registered with withSession
// (router.go:879), so removing the session requirement would let an
// unauthenticated caller reach the ring update handler instead of being
// rejected here. Origin and X-Ruru-Request are set because PATCH is state
// changing and B-005 requires them before the session check runs.
//
// Asserts the status code only, not the response message text.
func TestUpdateRingUpdateUnauthenticatedReturns401(t *testing.T) {
	t.Parallel()
	srv, _, _ := newTestServer(t)

	req := httptest.NewRequest(http.MethodPatch, "/api/v1/clients/update-ring-update-unauth-client/updates/rings/update-ring-update-unauth-ring", nil)
	req.RemoteAddr = "127.0.0.1"
	req.Header.Set("Origin", "https://localhost:9443")
	req.Header.Set("X-Ruru-Request", "1")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("PATCH /api/v1/clients/{clientID}/updates/rings/{ringID} without session: expected 401, got %d %s", rec.Code, rec.Body.String())
	}
}
