// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestClientSiteUpdateViewer403 verifies that a RoleViewer receives HTTP
// 403 on PATCH /api/v1/clients/{clientID}/sites/{siteID}
// (router.go:929, handleRenameClientSite). handleRenameClientSite calls
// requireWriteRole before touching the store, so the rejection is role
// driven. MemStore.RenameClientSite has no role check, so if
// requireWriteRole is removed the viewer's rename reaches the store and
// returns 200, failing this test.
//
// Asserts the status code only, not the response message text.
func TestClientSiteUpdateViewer403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	clientA, err := store.CreateClient(ctx, Client{ID: "client-site-update-viewer-403-client-a", Name: "Client A"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	site, err := store.CreateClientSite(ctx, clientA.ID, "Auckland HQ")
	if err != nil {
		t.Fatalf("create site: %v", err)
	}

	viewer := makeTestAdmin("viewer-site-update-403", auth.RoleViewer, []string{clientA.ID})
	srv := &Server{deps: Dependencies{Store: store}}

	req := httptest.NewRequest(http.MethodPatch, "/api/v1/clients/"+clientA.ID+"/sites/"+site.ID, jsonBody(map[string]any{
		"name": "Hacked",
	}))
	req.SetPathValue("clientID", clientA.ID)
	req.SetPathValue("siteID", site.ID)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
	rec := httptest.NewRecorder()
	srv.handleRenameClientSite(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer: PATCH %s returned %d, want 403", req.URL.Path, rec.Code)
	}
}
