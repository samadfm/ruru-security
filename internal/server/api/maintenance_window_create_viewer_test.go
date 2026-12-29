// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestMaintenanceWindowCreateViewer403 verifies that a RoleViewer receives HTTP
// 403 on POST /api/v1/clients/{clientID}/updates/windows. The handler calls
// requireWriteRole before step-up or any store access, so the rejection is role
// driven and the test fails if that gate is removed.
func TestMaintenanceWindowCreateViewer403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	clientA, err := store.CreateClient(ctx, Client{ID: "mw-create-client-a", Name: "Client A"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	viewer := makeTestAdmin("viewer", auth.RoleViewer, []string{clientA.ID})
	srv := &Server{deps: Dependencies{Store: store}}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/updates/windows", jsonBody(map[string]any{
		"name":             "Viewer Window",
		"schedule_type":    "weekly",
		"window_start_utc": "02:00",
		"window_end_utc":   "06:00",
	}))
	req.SetPathValue("clientID", clientA.ID)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
	rec := httptest.NewRecorder()
	srv.handleCreateMaintenanceWindow(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer: POST %s returned %d, want 403: %s", req.URL.Path, rec.Code, rec.Body.String())
	}
}
