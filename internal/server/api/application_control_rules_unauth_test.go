// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestAppControlRulesListUnauthenticatedReturns401 proves that GET
// /api/v1/policy-templates/{templateID}/app-control/allow-list without a
// session cookie is rejected with 401 Unauthorized. The route is registered
// with withSession (router.go:1010, handleListAppControlAllowList), so
// removing that middleware would make this test fail. The ApplicationControl
// feature flag is enabled in the test store, so the request reaches session
// auth rather than being rejected as a disabled preview route.
func TestAppControlRulesListUnauthenticatedReturns401(t *testing.T) {
	t.Parallel()
	srv, _, _ := newTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/policy-templates/app-control-rules-unauth-template/app-control/allow-list", nil)
	req.RemoteAddr = "127.0.0.1"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/policy-templates/{templateID}/app-control/allow-list without session: expected 401, got %d %s", rec.Code, rec.Body.String())
	}
}
