// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestScriptLibraryUpdateViewer403 verifies that a RoleViewer receives HTTP
// 403 on PATCH /api/v1/script-library/{scriptID} (router.go:1081,
// handleUpdateScriptLibrary) before any store access. The handler calls
// requireWriteRole first, so the rejection is role-driven. The test fails if
// that gate is removed.
func TestScriptLibraryUpdateViewer403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	clientA, err := store.CreateClient(ctx, Client{ID: "script-library-update-client-a", Name: "Client A"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	scriptID := "script-library-update-script-a"
	if _, err := store.CreateScriptLibrary(ctx, ScriptLibraryRecord{
		ID:         scriptID,
		TenantID:   clientA.ID,
		Name:       "Update target script",
		ScriptType: "powershell",
		IsBuiltin:  false,
		CreatedBy:  "owner@ruru.local",
		CreatedAt:  time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatalf("create script: %v", err)
	}

	viewer := makeTestAdmin("viewer", auth.RoleViewer, []string{clientA.ID})
	srv := &Server{deps: Dependencies{Store: store}}

	req := httptest.NewRequest(http.MethodPatch, "/api/v1/script-library/"+scriptID, jsonBody(map[string]any{"name": "Renamed by viewer"}))
	req.SetPathValue("scriptID", scriptID)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
	rec := httptest.NewRecorder()
	srv.handleUpdateScriptLibrary(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer: PATCH %s returned %d, want 403: %s", req.URL.Path, rec.Code, rec.Body.String())
	}
}
