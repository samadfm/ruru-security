// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestEnrolmentInstallTokenViewer403 verifies that creating or revoking an
// enrolment or install token rejects a viewer with HTTP 403 from the
// requireWriteRole gate, before any step-up or store access.
//
// roleForbidden asserts the 403 body is the write-role rejection ("write
// permission required") rather than a later step-up rejection ("step_up_required"),
// so the test fails if requireWriteRole is removed from any of these handlers:
//   - handleCreateToken        POST /api/v1/clients/{clientID}/tokens
//   - handleRevokeToken        POST /api/v1/clients/{clientID}/tokens/{tokenID}/revoke
//   - handleGenerateInstaller  POST /api/v1/clients/{clientID}/installer
//   - handleCreateInstallCode  POST /api/v1/clients/{clientID}/install-codes
func TestEnrolmentInstallTokenViewer403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	client, err := store.CreateClient(ctx, Client{Name: "Acme Ltd", Country: "NZ", ContactEmail: "it@acme.co.nz"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	srv := &Server{deps: Dependencies{Store: store}}

	viewer := &auth.Admin{
		ID:          "viewer-1",
		Role:        auth.RoleViewer,
		TenantIDs:   []string{client.ID},
		TenantRoles: map[string]auth.Role{client.ID: auth.RoleViewer},
	}

	type route struct {
		path   string
		body   any
		token  string
		handle func(s *Server, w http.ResponseWriter, r *http.Request)
	}

	tokenID := "viewer-token-1"
	routes := []route{
		{
			path:   "/api/v1/clients/" + client.ID + "/tokens",
			body:   map[string]any{"label": "Viewer token", "max_uses": 1, "ttl_hours": 24},
			handle: (*Server).handleCreateToken,
		},
		{
			path:   "/api/v1/clients/" + client.ID + "/tokens/" + tokenID + "/revoke",
			body:   nil,
			token:  tokenID,
			handle: (*Server).handleRevokeToken,
		},
		{
			path:   "/api/v1/clients/" + client.ID + "/installer",
			body:   map[string]any{"label": "Viewer installer", "max_uses": 1, "ttl_hours": 1},
			handle: (*Server).handleGenerateInstaller,
		},
		{
			path:   "/api/v1/clients/" + client.ID + "/install-codes",
			body:   map[string]any{"label": "Viewer install code", "kind": "windows"},
			handle: (*Server).handleCreateInstallCode,
		},
	}

	for _, rt := range routes {
		t.Run(rt.path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, rt.path, jsonBody(rt.body))
			req.SetPathValue("clientID", client.ID)
			if rt.token != "" {
				req.SetPathValue("tokenID", rt.token)
			}
			req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
			rec := httptest.NewRecorder()
			rt.handle(srv, rec, req)
			if !roleForbidden(rec) {
				t.Fatalf("viewer POST %s = %d, want 403 write permission required: %s", rt.path, rec.Code, rec.Body.String())
			}
		})
	}
}
