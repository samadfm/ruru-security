// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestScriptLibraryCreateRejectsMalformedJSON verifies that an authenticated
// Owner posting a body that is not valid JSON to the script library create
// route gets HTTP 400. POST /api/v1/script-library
// (router.go:1079, handleCreateScriptLibrary). The route decodes the body with
// decodeJSONStrict before any role, tenant or store check, so invalid JSON is
// rejected with 400. The test fails if the decode call or the 400 response is
// removed from handleCreateScriptLibrary.
func TestScriptLibraryCreateRejectsMalformedJSON(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewMemStore()
	srv := &Server{deps: Dependencies{Store: store}}

	clientID := "script-malformed-json-client-a"
	if _, err := store.CreateClient(ctx, Client{ID: clientID, Name: "Client A"}); err != nil {
		t.Fatalf("create client: %v", err)
	}

	owner := &auth.Admin{
		ID:        "owner-1",
		Email:     "owner@ruru.local",
		Role:      auth.RoleOwner,
		TenantIDs: []string{clientID},
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/script-library", bytes.NewBufferString("{not valid json"))
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, owner))
	rec := httptest.NewRecorder()
	srv.handleCreateScriptLibrary(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST %s with malformed JSON: expected 400, got %d", req.URL.Path, rec.Code)
	}
}
