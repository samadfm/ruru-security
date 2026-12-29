// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestSoftwareInstallUnauthenticatedReturns401 proves that POST
// /api/v1/clients/{clientID}/software/install without a session cookie is
// rejected with 401 Unauthorized. The route is registered with withSession
// (router.go:1073), so removing that middleware would make this test fail.
func TestSoftwareInstallUnauthenticatedReturns401(t *testing.T) {
	t.Parallel()
	srv, _, _ := newTestServer(t)

	body := bytes.NewReader([]byte(`{"targets":["00000000-0000-0000-0000-000000000002"],"package_id":"Example.Corp.App","source":"winget","version":"1.2.3","installer_sha256":"0000000000000000000000000000000000000000000000000000000000000000"}`))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/00000000-0000-0000-0000-000000000001/software/install", body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://localhost:9443")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	req.RemoteAddr = "127.0.0.1"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST /api/v1/clients/{clientID}/software/install without session: expected 401, got %d %s", rec.Code, rec.Body.String())
	}
}
