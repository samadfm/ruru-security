// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestHealthFixViewer403 verifies that a viewer (read-only role) receives HTTP
// 403 when creating a health exemption, which is the action that fixes (exempts)
// a failing health rule, before any step-up proof or store access.
//
// Route: POST /api/v1/clients/{clientID}/health/exemptions (router.go:833)
//
// handleCreateHealthExemption rejects a viewer with requireWriteRole before the
// store is touched. A mem store is enough because the handler never reaches the
// store for a viewer.
//
// Only the status code is asserted, never the message text.
//
// The test guards the requireWriteRole gate on the health fix action: a viewer
// must never be allowed to create a health exemption, so the response must be
// 403 and never a success (2xx).
func TestHealthFixViewer403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	clientA, err := store.CreateClient(ctx, Client{ID: "health-fix-viewer-client", Name: "Fix Viewer Client"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	viewer := &auth.Admin{
		ID:          "health-fix-viewer",
		Role:        auth.RoleViewer,
		TenantIDs:   []string{clientA.ID},
		TenantRoles: map[string]auth.Role{clientA.ID: auth.RoleViewer},
	}
	srv := &Server{deps: Dependencies{Store: store}}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/health/exemptions", jsonBody(map[string]any{
		"rule_id":      "RURU-HR-0001",
		"reason":       "Legacy line of business software incompatibility pending vendor update.",
		"expires_days": 30,
	}))
	req.Header.Set("Content-Type", "application/json")
	req.SetPathValue("clientID", clientA.ID)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
	rec := httptest.NewRecorder()
	srv.handleCreateHealthExemption(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer: POST %s = %d, want 403: %s", req.URL.Path, rec.Code, rec.Body.String())
	}
}
