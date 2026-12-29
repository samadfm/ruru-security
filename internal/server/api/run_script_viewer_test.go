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

// TestRunScriptViewer403 verifies that a RoleViewer is rejected with HTTP 403
// on the script run route before any store or step-up access.
//
// roleForbidden asserts the 403 body is the write-role rejection ("write
// permission required") from requireWriteRole, as distinct from a later
// step-up rejection. The test fails if requireWriteRole is removed from
// handleCreateScriptRunCommand.
func TestRunScriptViewer403(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewMemStore()
	srv := &Server{deps: Dependencies{Store: store}}

	clientID := "run-script-viewer-client"
	if _, err := store.CreateClient(ctx, Client{ID: clientID, Name: "Viewer Client"}); err != nil {
		t.Fatalf("create client: %v", err)
	}

	scriptID := "run-script-viewer-script"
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
		ID:          "viewer-run-script",
		Role:        auth.RoleViewer,
		TenantIDs:   []string{clientID},
		TenantRoles: map[string]auth.Role{clientID: auth.RoleViewer},
	}

	routes := []struct {
		method string
		path   string
		body   any
		handle func(s *Server, w http.ResponseWriter, r *http.Request)
	}{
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
