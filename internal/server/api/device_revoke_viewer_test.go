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

// TestDeviceRevokeViewer403 verifies that a viewer (read-only role) is
// rejected with 403 on the device revoke route.
//
// Route: POST /api/v1/clients/{clientID}/devices/{deviceID}/revoke
// (handleRevokeDevice, router.go:3720)
//
// The requireWriteRole gate runs before any step-up verification or store
// access, so a mem store is enough. The test fails if the viewer gate is
// removed from handleRevokeDevice, because the response would no longer be
// 403 "write permission required for this Client".
func TestDeviceRevokeViewer403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	clientA, err := store.CreateClient(ctx, Client{ID: "device-revoke-viewer-client", Name: "Viewer Client"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	viewer := &auth.Admin{
		ID:          "viewer",
		Role:        auth.RoleViewer,
		TenantIDs:   []string{clientA.ID},
		TenantRoles: map[string]auth.Role{clientA.ID: auth.RoleViewer},
	}
	srv := &Server{deps: Dependencies{Store: store}}

	path := fmt.Sprintf("/api/v1/clients/%s/devices/device-revoke-1/revoke", clientA.ID)
	req := httptest.NewRequest(http.MethodPost, path, jsonBody(map[string]any{}))
	req.SetPathValue("clientID", clientA.ID)
	req.SetPathValue("deviceID", "device-revoke-1")
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
	rec := httptest.NewRecorder()
	srv.handleRevokeDevice(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer: POST %s returned %d, want 403: %s", path, rec.Code, rec.Body.String())
	}
	var m map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("viewer: POST %s body not valid JSON: %v", path, err)
	}
	if m["error"] != "write permission required for this Client" {
		t.Fatalf("viewer: POST %s error = %q, want %q", path, m["error"], "write permission required for this Client")
	}
}
