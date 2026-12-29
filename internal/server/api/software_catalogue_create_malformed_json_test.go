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

// TestSoftwareCatalogueCreateRejectsMalformedJSON verifies that an authenticated
// Owner posting a body that is not valid JSON to the software catalogue create
// route gets HTTP 400. POST /api/v1/software-catalogue
// (router.go:1062, handleCreateSoftwareCatalogueEntry). The route checks the
// Owner role first, then decodes the body with decodeJSONStrict, so invalid JSON
// is rejected with 400 before any store write. The test fails if the decode
// call or the 400 response is removed from handleCreateSoftwareCatalogueEntry.
func TestSoftwareCatalogueCreateRejectsMalformedJSON(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewMemStore()
	srv := &Server{deps: Dependencies{Store: store}}

	clientID := "catalogue-malformed-json-client-a"
	if _, err := store.CreateClient(ctx, Client{ID: clientID, Name: "Client A"}); err != nil {
		t.Fatalf("create client: %v", err)
	}

	owner := &auth.Admin{
		ID:        "owner-1",
		Email:     "owner@ruru.local",
		Role:      auth.RoleOwner,
		TenantIDs: []string{clientID},
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/software-catalogue", bytes.NewBufferString("{not valid json"))
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, owner))
	rec := httptest.NewRecorder()
	srv.handleCreateSoftwareCatalogueEntry(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST %s with malformed JSON: expected 400, got %d", req.URL.Path, rec.Code)
	}
}
