// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestUpdateRingDeleteUnauthenticatedReturns401 proves that DELETE
// /api/v1/clients/{clientID}/updates/rings/{ringID} without a session cookie is
// rejected with 401 Unauthorized. The route is registered with withSession
// (router.go:880), so removing the session requirement would let an
// unauthenticated caller reach the ring delete handler instead of being
// rejected here. Origin and X-Ruru-Request are set because DELETE is state
// changing and B-005 requires them before the session check runs.
//
// The test fails if the withSession middleware or the session check on the
// route is removed: without it an unauthenticated DELETE would proceed past
// the session gate.
//
// Asserts the status code only, not the response message text.
func TestUpdateRingDeleteUnauthenticatedReturns401(t *testing.T) {
	t.Parallel()
	srv, _, _ := newTestServer(t)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/clients/update-ring-delete-unauth-client/updates/rings/update-ring-delete-unauth-ring", nil)
	req.RemoteAddr = "127.0.0.1"
	req.Header.Set("Origin", "https://localhost:9443")
	req.Header.Set("X-Ruru-Request", "1")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("DELETE /api/v1/clients/{clientID}/updates/rings/{ringID} without session: expected 401, got %d %s", rec.Code, rec.Body.String())
	}
}
