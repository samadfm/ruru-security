// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestUpdateRingCreateViewerReturns403 verifies that a RoleViewer receives HTTP
// 403 on POST /api/v1/clients/{clientID}/updates/rings.
// handleCreateUpdateRing calls requireWriteRole before decoding the body or
// running step-up, so the rejection is role-driven. MemStore.CreateUpdateRing
// has no role check, so if requireWriteRole is removed the viewer's create
// reaches the store and returns 201, failing this test.
func TestUpdateRingCreateViewerReturns403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	clientA, err := store.CreateClient(ctx, Client{ID: "update-ring-create-403-client-a", Name: "Client A"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	viewer := makeTestAdmin("viewer-update-ring-create-403", auth.RoleViewer, []string{clientA.ID})
	srv := &Server{deps: Dependencies{Store: store}}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/updates/rings", jsonBody(map[string]any{
		"name":        "Viewer ring",
		"description": "Viewer ring description",
		"order_index": 0,
		"site_id":     "",
		"tags":        []string{},
		"device_ids":  []string{},
	}))
	req.SetPathValue("clientID", clientA.ID)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
	rec := httptest.NewRecorder()
	srv.handleCreateUpdateRing(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer: POST %s returned %d, want 403", req.URL.Path, rec.Code)
	}
}
