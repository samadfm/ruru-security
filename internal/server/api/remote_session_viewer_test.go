// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestRemoteSessionAndShellViewer403 verifies that starting or ending a remote
// session, or running a script (remote shell), rejects a RoleViewer with HTTP
// 403 from the requireWriteRole gate, before any step-up or store access.
//
// roleForbidden asserts the 403 body is the write-role rejection ("write
// permission required") rather than a later step-up rejection, so the test
// fails if requireWriteRole is removed from any of these handlers:
//   - handleCreateRemoteSession      POST /api/v1/clients/{clientID}/remote/sessions
//   - handleEndRemoteSession         POST /api/v1/clients/{clientID}/remote/sessions/{sessionID}/end
//   - handleCreateScriptRunCommand   POST /api/v1/clients/{clientID}/scripts/run
func TestRemoteSessionAndShellViewer403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	client, err := store.CreateClient(ctx, Client{Name: "Viewer Remote Client", Country: "NZ", ContactEmail: "it@viewer.co.nz"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	srv := &Server{deps: Dependencies{Store: store}}

	viewer := &auth.Admin{
		ID:          "viewer-remote",
		Role:        auth.RoleViewer,
		TenantIDs:   []string{client.ID},
		TenantRoles: map[string]auth.Role{client.ID: auth.RoleViewer},
	}
	writer := &auth.Admin{
		ID:        "writer-remote",
		Role:      auth.RoleClientAdmin,
		TenantIDs: []string{client.ID},
		TenantRoles: map[string]auth.Role{
			client.ID: auth.RoleClientAdmin,
		},
	}

	sessionID := "11111111-1111-4111-8111-111111111111"
	deviceID := "22222222-2222-4222-8222-222222222222"
	scriptID := "script-1"

	type route struct {
		path      string
		body      any
		sessionID string
		handle    func(s *Server, w http.ResponseWriter, r *http.Request)
	}

	routes := []route{
		{
			path:   "/api/v1/clients/" + client.ID + "/remote/sessions",
			body:   map[string]any{"device_id": deviceID, "mode": "attended", "one_time_password": "000000"},
			handle: (*Server).handleCreateRemoteSession,
		},
		{
			path:      "/api/v1/clients/" + client.ID + "/remote/sessions/" + sessionID + "/end",
			body:      nil,
			sessionID: sessionID,
			handle:    (*Server).handleEndRemoteSession,
		},
		{
			path:   "/api/v1/clients/" + client.ID + "/scripts/run",
			body:   map[string]any{"targets": []string{deviceID}, "script_id": scriptID, "version": 1},
			handle: (*Server).handleCreateScriptRunCommand,
		},
	}

	for _, rt := range routes {
		t.Run(rt.path, func(t *testing.T) {
			t.Run("viewer gets 403", func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, rt.path, jsonBody(rt.body))
				req.SetPathValue("clientID", client.ID)
				if rt.sessionID != "" {
					req.SetPathValue("sessionID", rt.sessionID)
				}
				req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
				rec := httptest.NewRecorder()
				rt.handle(srv, rec, req)
				if !roleForbidden(rec) {
					t.Fatalf("viewer POST %s = %d, want 403 write permission required: %s", rt.path, rec.Code, rec.Body.String())
				}
			})
			t.Run("writer not rejected for role", func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, rt.path, jsonBody(rt.body))
				req.SetPathValue("clientID", client.ID)
				if rt.sessionID != "" {
					req.SetPathValue("sessionID", rt.sessionID)
				}
				req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, writer))
				rec := httptest.NewRecorder()
				rt.handle(srv, rec, req)
				if rec.Code == http.StatusForbidden && roleForbidden(rec) {
					t.Fatalf("writer: %s rejected for role (%d): %s", rt.path, rec.Code, rec.Body.String())
				}
			})
		})
	}
}
