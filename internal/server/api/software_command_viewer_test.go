// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestSoftwareInstallUninstallViewer403 verifies that a viewer role is rejected
// with 403 on software install and software uninstall command creation. The
// viewer gate (requireWriteRole) runs before any store access, so a mem store
// is enough. The test fails if the viewer gate is removed from either handler.
func TestSoftwareInstallUninstallViewer403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	clientA, err := store.CreateClient(ctx, Client{ID: "software-client-a", Name: "Client A"})
	if err != nil {
		t.Fatalf("create client: %v", err)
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
			method: http.MethodPost,
			path:   fmt.Sprintf("/api/v1/clients/%s/software/install", clientA.ID),
			body: map[string]any{
				"targets":          []string{"device-1"},
				"package_id":       "Test.PackageA",
				"source":           "winget",
				"version":          "1.0.0",
				"installer_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			},
			handle: (*Server).handleCreateSoftwareInstallCommand,
		},
		{
			method: http.MethodPost,
			path:   fmt.Sprintf("/api/v1/clients/%s/software/uninstall", clientA.ID),
			body: map[string]any{
				"targets":          []string{"device-1"},
				"package_id":       "Test.PackageA",
				"version":          "1.0.0",
				"uninstall_string": "winget uninstall --id Test.PackageA --version 1.0.0 --disable-interactivity",
			},
			handle: (*Server).handleCreateSoftwareUninstallCommand,
		},
	}

	for _, rt := range routes {
		t.Run(rt.path, func(t *testing.T) {
			req := httptest.NewRequest(rt.method, rt.path, jsonBody(rt.body))
			req.SetPathValue("clientID", clientA.ID)
			req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
			rec := httptest.NewRecorder()
			rt.handle(srv, rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("viewer: %s %s returned %d, want 403: %s", rt.method, rt.path, rec.Code, rec.Body.String())
			}
			var m map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
				t.Fatalf("viewer: %s %s body not valid JSON: %v", rt.method, rt.path, err)
			}
			if m["error"] != "write permission required for this Client" {
				t.Fatalf("viewer: %s %s error = %q, want %q", rt.method, rt.path, m["error"], "write permission required for this Client")
			}
		})
	}
}
