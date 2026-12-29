// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestScriptLibraryViewerCannotCreateEditDeleteRun verifies that a viewer role
// cannot create, edit, delete, or run a script library script. Every write
// route must reject the viewer with 403 from its requireWriteRole gate.
//
// The test fails if the fix is removed: dropping requireWriteRole from a route
// leaves the handler's CanWriteTenant check, which still returns 403 for a
// viewer but with a different error message, so the message assertion below
// catches the missing gate. For script run, removing requireWriteRole lets the
// viewer past the role check entirely, so the request no longer returns the
// write-permission rejection.
func TestScriptLibraryViewerCannotCreateEditDeleteRun(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewMemStore()
	srv := &Server{deps: Dependencies{Store: store}}

	clientID := "viewer-client-a"
	if _, err := store.CreateClient(ctx, Client{ID: clientID, Name: "Client A"}); err != nil {
		t.Fatalf("create client: %v", err)
	}

	scriptID := "viewer-script-1"
	if _, err := store.CreateScriptLibrary(ctx, ScriptLibraryRecord{
		ID:         scriptID,
		TenantID:   clientID,
		Name:       "Viewer target script",
		ScriptType: "powershell",
		IsBuiltin:  false,
		CreatedBy:  "owner@ruru.local",
		CreatedAt:  time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatalf("create script: %v", err)
	}

	viewer := &auth.Admin{
		ID:          "viewer-1",
		Role:        auth.RoleViewer,
		TenantIDs:   []string{clientID},
		TenantRoles: map[string]auth.Role{clientID: auth.RoleViewer},
	}

	type route struct {
		method string
		path   string
		body   any
		handle func(s *Server, w http.ResponseWriter, r *http.Request)
	}

	routes := []route{
		{
			method: http.MethodPost,
			path:   "/api/v1/script-library",
			body:   map[string]any{"name": "Evil script", "script_type": "powershell", "tenant_id": clientID},
			handle: (*Server).handleCreateScriptLibrary,
		},
		{
			method: http.MethodPatch,
			path:   "/api/v1/script-library/" + scriptID,
			body:   map[string]any{"name": "Renamed by viewer"},
			handle: (*Server).handleUpdateScriptLibrary,
		},
		{
			method: http.MethodDelete,
			path:   "/api/v1/script-library/" + scriptID,
			body:   nil,
			handle: (*Server).handleDeleteScriptLibrary,
		},
		{
			method: http.MethodPost,
			path:   "/api/v1/clients/" + clientID + "/scripts/run",
			body:   map[string]any{"targets": []string{"dev-1"}, "script_id": scriptID, "version": 1},
			handle: (*Server).handleCreateScriptRunCommand,
		},
	}

	for _, rt := range routes {
		t.Run(rt.path, func(t *testing.T) {
			req := httptest.NewRequest(rt.method, rt.path, jsonBody(rt.body))
			req.SetPathValue("clientID", clientID)
			req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
			rec := httptest.NewRecorder()
			rt.handle(srv, rec, req)
			if !roleForbidden(rec) {
				t.Fatalf("viewer %s %s = %d, want 403 write permission required: %s", rt.method, rt.path, rec.Code, rec.Body.String())
			}
		})
	}
}
