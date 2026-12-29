// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestPolicySaveViewer403 verifies that a RoleViewer receives HTTP 403 on the
// policy save route before any store access.
//
// handleSavePolicy calls requireWriteRole before validating the body or
// touching the store. A viewer is never a write role on any tenant, so
// CanWriteTenant is false and the handler returns 403 "write permission
// required for this Client".
//
// The test fails if requireWriteRole is removed from handleSavePolicy: the
// viewer's request would then reach the store and return 200 instead of 403.
func TestPolicySaveViewer403(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewMemStore()
	srv := &Server{deps: Dependencies{Store: store}}

	clientID := "policy-save-viewer-client"
	if _, err := store.CreateClient(ctx, Client{ID: clientID, Name: "Viewer Client"}); err != nil {
		t.Fatalf("create client: %v", err)
	}

	viewer := &auth.Admin{
		ID:          "viewer-policy-save",
		Role:        auth.RoleViewer,
		TenantIDs:   []string{clientID},
		TenantRoles: map[string]auth.Role{clientID: auth.RoleViewer},
	}

	body := map[string]any{"name": "Viewer policy", "template": "strict", "modules": map[string]any{}}

	req := httptest.NewRequest(http.MethodPut, "/api/v1/clients/"+clientID+"/policies", jsonBody(body))
	req.SetPathValue("clientID", clientID)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
	rec := httptest.NewRecorder()
	srv.handleSavePolicy(rec, req)
	if !roleForbidden(rec) {
		t.Fatalf("viewer PUT policies = %d, want 403 write permission required: %s", rec.Code, rec.Body.String())
	}

	// Contrast: a write role on the same tenant can save, proving the route
	// works and that the viewer 403 is role driven rather than a route or
	// store failure.
	writer := &auth.Admin{
		ID:          "writer-policy-save",
		Role:        auth.RoleClientAdmin,
		TenantIDs:   []string{clientID},
		TenantRoles: map[string]auth.Role{clientID: auth.RoleClientAdmin},
	}
	reqW := httptest.NewRequest(http.MethodPut, "/api/v1/clients/"+clientID+"/policies", jsonBody(body))
	reqW.SetPathValue("clientID", clientID)
	reqW = reqW.WithContext(auth.WithPrincipal(reqW.Context(), &auth.Session{}, writer))
	recW := httptest.NewRecorder()
	srv.handleSavePolicy(recW, reqW)
	if recW.Code != http.StatusOK {
		t.Fatalf("writer PUT policies = %d, want 200: %s", recW.Code, recW.Body.String())
	}

}
