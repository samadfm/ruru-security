// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestUpdateRingPutMissingReturns405 proves that PUT
// /api/v1/clients/{clientID}/updates/rings/{ringID} returns the real status
// (HTTP 405 Method Not Allowed) because no PUT route is registered for update
// rings: router.go:879-880 register only PATCH and DELETE on that path. The
// mux rejects an unsupported method on a matching path before any handler or
// per-route auth wrapper runs, so no session or step-up is involved.
//
// The test fails if a PUT route is added for update rings or if the router
// stops rejecting unsupported methods, because the status would no longer be
// 405. B-005 headers (Origin, X-Ruru-Request, Sec-Fetch-Site) are set so the
// request reaches the mux rather than being rejected earlier by middleware.
//
// Asserts the status code only, not the response message text.
func TestUpdateRingPutMissingReturns405(t *testing.T) {
	t.Parallel()
	srv, _, _ := newTestServer(t)

	req := httptest.NewRequest(http.MethodPut, "/api/v1/clients/update-ring-put-missing-client/updates/rings/00000000-0000-4000-8000-000000000001", nil)
	req.RemoteAddr = "127.0.0.1"
	req.Header.Set("Origin", "https://localhost:9443")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT /api/v1/clients/{clientID}/updates/rings/{ringID}: expected 405, got %d %s", rec.Code, rec.Body.String())
	}
}
