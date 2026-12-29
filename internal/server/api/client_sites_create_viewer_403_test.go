// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestClientSiteCreateViewerReturns403 verifies that a RoleViewer receives HTTP
// 403 on POST /api/v1/clients/{clientID}/sites. handleCreateClientSite calls
// requireWriteRole before touching the store, so the rejection is role-driven.
// MemStore.CreateClientSite has no role check, so if requireWriteRole is removed
// the viewer's create reaches the store and returns 201, failing this test.
func TestClientSiteCreateViewerReturns403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	clientA, err := store.CreateClient(ctx, Client{ID: "client-site-create-403-client-a", Name: "Client A"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	viewer := makeTestAdmin("viewer-403", auth.RoleViewer, []string{clientA.ID})
	srv := &Server{deps: Dependencies{Store: store}}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/sites", jsonBody(map[string]any{
		"name": "Auckland HQ",
	}))
	req.SetPathValue("clientID", clientA.ID)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
	rec := httptest.NewRecorder()
	srv.handleCreateClientSite(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer: POST %s returned %d, want 403", req.URL.Path, rec.Code)
	}
}
