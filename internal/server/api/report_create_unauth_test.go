// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestReportCreateUnauthenticatedReturns401 proves that POST
// /api/v1/clients/{clientID}/reports/generate without a session cookie is
// rejected with 401 Unauthorized. The route is registered with withSession
// (router.go:901), so removing that middleware would make this test fail.
func TestReportCreateUnauthenticatedReturns401(t *testing.T) {
	t.Parallel()
	srv, _, _ := newTestServer(t)

	body := bytes.NewReader([]byte(`{"report_type":"monthly_security","format":"pdf"}`))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/report-create-unauth-client/reports/generate", body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://localhost:9443")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.RemoteAddr = "127.0.0.1"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST /api/v1/clients/{clientID}/reports/generate without session: expected 401, got %d %s", rec.Code, rec.Body.String())
	}
}
