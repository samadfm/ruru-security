// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestOIDCProviderSaveViewer403 verifies that a viewer role receives HTTP 403
// on PUT /api/v1/settings/oidc (handleSaveOIDCProvider). requireWriteRole
// rejects auth.RoleViewer before any step-up verification or store access.
// The test fails if the requireWriteRole guard is removed from the handler.
//
// Route covered:
//   - PUT /api/v1/settings/oidc (router.go:792, handleSaveOIDCProvider)
func TestOIDCProviderSaveViewer403(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewMemStore()

	client, err := store.CreateClient(ctx, Client{Name: "OIDC Save Viewer Ltd"})
	if err != nil {
		t.Fatal(err)
	}

	srv := &Server{deps: Dependencies{Store: store}}

	viewer := makeTestAdmin("viewer-oidc-save", auth.RoleViewer, []string{client.ID})

	req := httptest.NewRequest(http.MethodPut, "/api/v1/settings/oidc", jsonBody(map[string]any{
		"scope":         "client",
		"client_id":     client.ID,
		"issuer":        "https://accounts.google.com",
		"client_app_id": "viewer-save",
	}))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
	rec := httptest.NewRecorder()
	srv.handleSaveOIDCProvider(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer PUT /api/v1/settings/oidc = %d, want 403", rec.Code)
	}
}
