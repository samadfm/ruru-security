// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestMaintenanceWindowDeleteViewer403 verifies that a RoleViewer receives
// HTTP 403 on the maintenance window delete route from requireWriteRole,
// before any step-up or store access.
//
// The test fails if requireWriteRole is removed from
// handleDeleteMaintenanceWindow: without the gate the viewer would proceed
// past the role check and reach step-up or the store, which roleForbidden
// does not match.
func TestMaintenanceWindowDeleteViewer403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	clientA, err := store.CreateClient(ctx, Client{ID: "maintenance-delete-viewer-client", Name: "Delete Viewer Client"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	srv := &Server{deps: Dependencies{Store: store}}

	viewer := &auth.Admin{
		ID:          "maintenance-delete-viewer",
		Role:        auth.RoleViewer,
		TenantIDs:   []string{clientA.ID},
		TenantRoles: map[string]auth.Role{clientA.ID: auth.RoleViewer},
	}

	path := fmt.Sprintf("/api/v1/clients/%s/updates/windows/window-1", clientA.ID)

	t.Run("viewer delete maintenance window is 403", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodDelete, path, nil)
		req.SetPathValue("clientID", clientA.ID)
		req.SetPathValue("windowID", "window-1")
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
		rec := httptest.NewRecorder()
		srv.handleDeleteMaintenanceWindow(rec, req)
		if !roleForbidden(rec) {
			t.Fatalf("viewer delete maintenance window = %d, want 403: %s", rec.Code, rec.Body.String())
		}
	})
}
