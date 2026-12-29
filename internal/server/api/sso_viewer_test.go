// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestOIDCProviderSaveDeleteViewer403 verifies that a viewer role receives 403
// on OIDC SSO provider save and delete, for both installation scope and
// per-Client scope. requireWriteRole rejects viewers before any step-up
// verification or store access. If the guard is removed from either handler,
// the viewer receives a different response instead of 403 and this test fails.
//
// Routes covered:
//   - PUT /api/v1/settings/oidc (handleSaveOIDCProvider), installation scope
//   - PUT /api/v1/settings/oidc (handleSaveOIDCProvider), client scope
//   - DELETE /api/v1/settings/oidc (handleDeleteOIDCProvider), installation scope
//   - DELETE /api/v1/settings/oidc (handleDeleteOIDCProvider), client scope
func TestOIDCProviderSaveDeleteViewer403(t *testing.T) {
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

	owner := &auth.Admin{
		ID:          "owner-1",
		Role:        auth.RoleOwner,
		TenantIDs:   []string{client.ID},
		TenantRoles: map[string]auth.Role{client.ID: auth.RoleOwner},
	}

	type route struct {
		name   string
		method string
		path   string
		body   any
		handle func(s *Server, w http.ResponseWriter, r *http.Request)
	}

	routes := []route{
		{
			name:   "save OIDC provider installation scope",
			method: http.MethodPut,
			path:   "/api/v1/settings/oidc",
			body:   map[string]any{"scope": "installation", "issuer": "https://accounts.google.com", "client_app_id": "viewer-install"},
			handle: (*Server).handleSaveOIDCProvider,
		},
		{
			name:   "save OIDC provider client scope",
			method: http.MethodPut,
			path:   "/api/v1/settings/oidc",
			body:   map[string]any{"scope": "client", "client_id": client.ID, "issuer": "https://accounts.google.com", "client_app_id": "viewer-client"},
			handle: (*Server).handleSaveOIDCProvider,
		},
		{
			name:   "delete OIDC provider installation scope",
			method: http.MethodDelete,
			path:   "/api/v1/settings/oidc",
			body:   map[string]any{"scope": "installation"},
			handle: (*Server).handleDeleteOIDCProvider,
		},
		{
			name:   "delete OIDC provider client scope",
			method: http.MethodDelete,
			path:   "/api/v1/settings/oidc",
			body:   map[string]any{"scope": "client", "client_id": client.ID},
			handle: (*Server).handleDeleteOIDCProvider,
		},
	}

	for _, rt := range routes {
		t.Run(rt.name, func(t *testing.T) {
			// A viewer must be rejected with 403 from requireWriteRole before
			// any step-up verification or store access.
			req := httptest.NewRequest(rt.method, rt.path, jsonBody(rt.body))
			req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
			rec := httptest.NewRecorder()
			rt.handle(srv, rec, req)
			if !roleForbidden(rec) {
				t.Fatalf("%s: viewer = %d, want 403 write permission required: %s", rt.name, rec.Code, rec.Body.String())
			}
		})

		t.Run("owner not rejected by requireWriteRole on "+rt.name, func(t *testing.T) {
			req := httptest.NewRequest(rt.method, rt.path, jsonBody(rt.body))
			req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, owner))
			rec := httptest.NewRecorder()
			rt.handle(srv, rec, req)
			if roleForbidden(rec) {
				t.Fatalf("%s: owner rejected by requireWriteRole (%d): %s", rt.name, rec.Code, rec.Body.String())
			}
		})
	}
}
