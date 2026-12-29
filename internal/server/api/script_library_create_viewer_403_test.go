// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestScriptLibraryCreateViewer403 verifies that a RoleViewer receives HTTP
// 403 on the script library create route
// POST /api/v1/script-library (router.go:1079, handleCreateScriptLibrary)
// before any store access. The handler calls requireWriteRole first, so the
// rejection is role-driven. The test fails if that gate is removed.
func TestScriptLibraryCreateViewer403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	clientA, err := store.CreateClient(ctx, Client{ID: "script-library-create-client-a", Name: "Client A"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	viewer := makeTestAdmin("viewer-script-library-create", auth.RoleViewer, []string{clientA.ID})
	srv := &Server{deps: Dependencies{Store: store}}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/script-library", jsonBody(map[string]any{
		"name":        "Evil script",
		"script_type": "powershell",
		"tenant_id":   clientA.ID,
	}))
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
	rec := httptest.NewRecorder()
	srv.handleCreateScriptLibrary(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer: POST %s returned %d, want 403: %s", req.URL.Path, rec.Code, rec.Body.String())
	}
}
