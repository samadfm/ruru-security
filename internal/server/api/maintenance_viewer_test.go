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

// TestMaintenanceWindowViewerCreate403 verifies that a viewer role is rejected
// with HTTP 403 creating a maintenance window, via the requireWriteRole gate in
// handleCreateMaintenanceWindow, before any step-up or store access.
//
// The gate runs first: a RoleViewer on the client receives "write permission
// required for this Client". The owner passes the same gate and is only
// stopped later by step-up, proving the 403 is role driven.
//
// The test fails if requireWriteRole is removed from the handler: without the
// gate the viewer proceeds past the role check and the rejection becomes the
// step-up refusal (or a store write), which roleForbidden does not match.
func TestMaintenanceWindowViewerCreate403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	clientA, err := store.CreateClient(ctx, Client{ID: "maintenance-viewer-client", Name: "Viewer Client"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	srv := &Server{deps: Dependencies{Store: store}}

	viewer := &auth.Admin{
		ID:          "maintenance-viewer",
		Role:        auth.RoleViewer,
		TenantIDs:   []string{clientA.ID},
		TenantRoles: map[string]auth.Role{clientA.ID: auth.RoleViewer},
	}
	owner := &auth.Admin{
		ID:          "maintenance-owner",
		Role:        auth.RoleOwner,
		TenantIDs:   []string{clientA.ID},
		TenantRoles: map[string]auth.Role{clientA.ID: auth.RoleOwner},
	}

	createBody := map[string]any{
		"name":             "Viewer Window",
		"schedule_type":    "weekly",
		"window_start_utc": "02:00",
		"window_end_utc":   "06:00",
		"reboot_policy":    "if_required",
		"enabled":          false,
	}

	path := fmt.Sprintf("/api/v1/clients/%s/updates/windows", clientA.ID)

	t.Run("viewer create maintenance window is 403", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, path, jsonBody(createBody))
		req.SetPathValue("clientID", clientA.ID)
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
		rec := httptest.NewRecorder()
		srv.handleCreateMaintenanceWindow(rec, req)
		if !roleForbidden(rec) {
			t.Fatalf("viewer create maintenance window = %d, want 403 write permission required: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("owner not rejected by requireWriteRole", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, path, jsonBody(createBody))
		req.SetPathValue("clientID", clientA.ID)
		req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, owner))
		rec := httptest.NewRecorder()
		srv.handleCreateMaintenanceWindow(rec, req)
		if roleForbidden(rec) {
			t.Fatalf("owner rejected by requireWriteRole (%d): %s", rec.Code, rec.Body.String())
		}
	})
}
