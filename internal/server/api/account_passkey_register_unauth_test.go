// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestAccountPasskeyRegisterBeginUnauthenticatedGets401 proves that an
// unauthenticated caller cannot start passkey registration on the My Account
// route. It fails if /api/v1/account/passkeys/begin is ever registered
// pre-auth or the session middleware is bypassed.
func TestAccountPasskeyRegisterBeginUnauthenticatedGets401(t *testing.T) {
	t.Parallel()
	srv, _, _ := newTestServer(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/account/passkeys/begin", nil)
	req.Header.Set("Origin", "https://localhost:9443")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST /api/v1/account/passkeys/begin without session = %d, want 401: %s", rec.Code, rec.Body.String())
	}
}
