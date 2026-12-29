// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestClientCreateMalformedJSONBody400 verifies that an authenticated Owner
// posting a body that is not valid JSON to the client create route gets HTTP
// 400.
//
// handleCreateClient decodes the body with decodeJSONStrict before validating
// or touching the store. If the strict decode or its BadRequest mapping is
// removed, malformed bodies are no longer rejected with 400 and this test
// fails. Only the HTTP status code is asserted, never the message text.
//
// Route: POST /api/v1/clients (router.go:703), withSession and withMSP.
func TestClientCreateMalformedJSONBody400(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	authSvc := newTestAuthService(t)
	srv := &Server{deps: Dependencies{Store: store, Auth: authSvc}}

	client, err := store.CreateClient(ctx, Client{Name: "Malformed Client Ltd"})
	if err != nil {
		t.Fatal(err)
	}

	owner := makeTestAdmin("owner-1", auth.RoleOwner, []string{client.ID})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients", strings.NewReader("{not valid json"))
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{ID: "sess-owner"}, owner))
	req.Header.Set("Origin", "https://test.ruru.local")
	req.Header.Set("X-Ruru-Request", "1")
	req.Header.Set("Content-Type", "application/json")

	rec := httptest.NewRecorder()
	srv.handleCreateClient(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed JSON body = %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
	}
}
