// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestShadowCopyScheduleDeleteUnauthenticatedReturns401 proves that DELETE
// /api/v1/clients/{clientID}/shadow-copy/schedules/{scheduleID} without a
// session cookie is rejected with 401 Unauthorized. The route is registered
// with withSession (router.go:1044), so removing that middleware would let an
// unauthenticated request reach the store, which returns 404 for an unknown
// schedule, making this test fail. The Origin, Sec-Fetch-Site and
// X-Ruru-Request headers satisfy the pre-auth request validation (B-005) so
// the request reaches session auth instead of being rejected earlier with 403.
//
// Asserts the status code only, not the response message text.
func TestShadowCopyScheduleDeleteUnauthenticatedReturns401(t *testing.T) {
	t.Parallel()
	srv, _, _ := newTestServer(t)

	req := httptest.NewRequest(http.MethodDelete,
		"/api/v1/clients/shadow-copy-schedule-delete-unauth-client/shadow-copy/schedules/shadow-copy-schedule-delete-unauth-schedule", nil)
	req.Header.Set("Origin", "https://localhost:9443")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.RemoteAddr = "127.0.0.1"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("DELETE /api/v1/clients/{clientID}/shadow-copy/schedules/{scheduleID} without session: expected 401, got %d %s", rec.Code, rec.Body.String())
	}
}
