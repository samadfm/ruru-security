// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestOIDCProviderViewer403 verifies that a viewer role receives 403 when
// creating, updating, or deleting OIDC SSO providers (installation scope and
// per-Client scope). requireWriteRole rejects viewers before any step-up or
// store access. If the guard is removed from either handler, the viewer
// receives a success response instead of 403 and this test fails.
//
// Routes covered:
//   - PUT /api/v1/settings/oidc (handleSaveOIDCProvider), installation scope
//   - PUT /api/v1/settings/oidc (handleSaveOIDCProvider), client scope
//   - DELETE /api/v1/settings/oidc (handleDeleteOIDCProvider), installation scope
//   - DELETE /api/v1/settings/oidc (handleDeleteOIDCProvider), client scope
func TestOIDCProviderViewer403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	client, err := store.CreateClient(ctx, Client{Name: "ViewerCo Ltd"})
	if err != nil {
		t.Fatal(err)
	}

	srv := &Server{deps: Dependencies{Store: store}}

	viewer := &auth.Admin{
		ID:          "viewer-1",
		Role:        auth.RoleViewer,
		TenantIDs:   []string{client.ID},
		TenantRoles: map[string]auth.Role{client.ID: auth.RoleViewer},
	}

	type route struct {
		method string
		path   string
		body   any
		handle func(s *Server, w http.ResponseWriter, r *http.Request)
	}

	routes := []route{
		{
			method: http.MethodPut,
			path:   "/api/v1/settings/oidc",
			body:   map[string]any{"scope": "installation", "issuer": "https://accounts.google.com", "client_app_id": "viewer-install"},
			handle: (*Server).handleSaveOIDCProvider,
		},
		{
			method: http.MethodPut,
			path:   "/api/v1/settings/oidc",
			body:   map[string]any{"scope": "client", "client_id": client.ID, "issuer": "https://accounts.google.com", "client_app_id": "viewer-client"},
			handle: (*Server).handleSaveOIDCProvider,
		},
		{
			method: http.MethodDelete,
			path:   "/api/v1/settings/oidc",
			body:   map[string]any{"scope": "installation"},
			handle: (*Server).handleDeleteOIDCProvider,
		},
		{
			method: http.MethodDelete,
			path:   "/api/v1/settings/oidc",
			body:   map[string]any{"scope": "client", "client_id": client.ID},
			handle: (*Server).handleDeleteOIDCProvider,
		},
	}

	for _, rt := range routes {
		t.Run(rt.method+" "+rt.path, func(t *testing.T) {
			req := httptest.NewRequest(rt.method, rt.path, jsonBody(rt.body))
			req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
			rec := httptest.NewRecorder()
			rt.handle(srv, rec, req)
			if !roleForbidden(rec) {
				t.Fatalf("viewer %s %s = %d, want 403 write permission required: %s", rt.method, rt.path, rec.Code, rec.Body.String())
			}
		})
	}
}
