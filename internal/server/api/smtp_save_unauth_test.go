// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestSMTPUnauthenticatedSaveReturns401 proves that PUT
// /api/v1/settings/smtp without a session cookie is rejected
// with 401 Unauthorized. The route is registered with withSession
// (router.go:789), so removing that middleware would make this test fail.
func TestSMTPUnauthenticatedSaveReturns401(t *testing.T) {
	t.Parallel()
	srv, _, _ := newTestServer(t)

	body := bytes.NewBufferString(`{"host":"smtp.example.com","port":587,"tls_mode":"starttls","username":"alerts@example.com","password":"app-pass","from_address":"alerts@example.com"}`)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/settings/smtp", body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://localhost:9443")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.RemoteAddr = "127.0.0.1"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("PUT /api/v1/settings/smtp without session: expected 401, got %d %s", rec.Code, rec.Body.String())
	}
}
