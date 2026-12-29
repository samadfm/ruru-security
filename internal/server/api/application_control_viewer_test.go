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

// TestAppControlViewerWriteRoutes verifies that a viewer role is rejected with
// 403 on every write route in application_control.go: updating application
// control settings, adding an allow list entry, and deleting an allow list
// entry. The role check runs before any store access, so a mem store is enough.
// The test fails if a write route's role check is removed.
func TestAppControlViewerWriteRoutes(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	clientA, err := store.CreateClient(ctx, Client{ID: "app-control-client-a", Name: "Client A"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	templateID := "app-control-template-a"
	if _, err := store.CreatePolicyTemplate(ctx, PolicyTemplate{
		ID:       templateID,
		TenantID: clientA.ID,
		Name:     "Application Control",
	}, nil, "owner"); err != nil {
		t.Fatalf("create policy template: %v", err)
	}

	viewer := &auth.Admin{ID: "viewer", Role: auth.RoleViewer, TenantIDs: []string{clientA.ID}}
	srv := &Server{deps: Dependencies{Store: store}}

	type route struct {
		method string
		path   string
		body   any
		handle func(s *Server, w http.ResponseWriter, r *http.Request)
	}

	routes := []route{
		{
			method: http.MethodPatch,
			path:   fmt.Sprintf("/api/v1/policy-templates/%s/app-control", templateID),
			body:   AppControlSettingsRequest{Mode: AppControlOff, ChangeSummary: "turn off"},
			handle: (*Server).handleUpdateAppControlSettings,
		},
		{
			method: http.MethodPost,
			path:   fmt.Sprintf("/api/v1/policy-templates/%s/app-control/allow-list", templateID),
			body:   AppControlAllowListEntry{Type: "path", Value: `C:\Windows\System32\notepad.exe`, FriendlyName: "Notepad"},
			handle: (*Server).handleAddAppControlAllowListEntry,
		},
		{
			method: http.MethodDelete,
			path:   fmt.Sprintf("/api/v1/policy-templates/%s/app-control/allow-list/entry-1", templateID),
			handle: (*Server).handleDeleteAppControlAllowListEntry,
		},
	}

	for _, rt := range routes {
		t.Run(rt.path, func(t *testing.T) {
			req := httptest.NewRequest(rt.method, rt.path, jsonBody(rt.body))
			req.SetPathValue("templateID", templateID)
			req.SetPathValue("entryID", "entry-1")
			req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
			rec := httptest.NewRecorder()
			rt.handle(srv, rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("viewer: %s %s returned %d, want 403: %s", rt.method, rt.path, rec.Code, rec.Body.String())
			}
		})
	}
}
