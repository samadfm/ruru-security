// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestNotificationChannelListUnauthenticatedReturns401 proves that GET
// /api/v1/clients/{clientID}/notification-channels without a session cookie is
// rejected with 401 Unauthorized. The route is registered with withSession
// (router.go:961), so removing that middleware would make this test fail.
func TestNotificationChannelListUnauthenticatedReturns401(t *testing.T) {
	t.Parallel()
	srv, _, _ := newTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/clients/notification-list-unauth-client/notification-channels", nil)
	req.RemoteAddr = "127.0.0.1"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/clients/{clientID}/notification-channels without session: expected 401, got %d %s", rec.Code, rec.Body.String())
	}
}
