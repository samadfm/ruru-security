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

// TestScriptLibraryDeleteViewerRole403 verifies that a RoleViewer receives HTTP
// 403 on the script library delete route. handleDeleteScriptLibrary begins
// with requireWriteRole, which rejects auth.RoleViewer before the store is
// touched. The test fails if that role gate is removed.
//
// Route covered:
//   - DELETE /api/v1/script-library/{scriptID}
//     (router.go:1082, handleDeleteScriptLibrary)
func TestScriptLibraryDeleteViewerRole403(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewMemStore()

	client, err := store.CreateClient(ctx, Client{Name: "ScriptLibraryDeleteViewerRole Ltd"})
	if err != nil {
		t.Fatal(err)
	}

	scriptID := "script-library-delete-viewer-role-1"
	if _, err := store.CreateScriptLibrary(ctx, ScriptLibraryRecord{
		ID:         scriptID,
		TenantID:   client.ID,
		Name:       "Viewer target script",
		ScriptType: "powershell",
		IsBuiltin:  false,
		CreatedBy:  "owner@ruru.local",
		CreatedAt:  time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatalf("create script: %v", err)
	}

	srv := &Server{deps: Dependencies{Store: store}}

	viewer := makeTestAdmin("viewer-delete-script-library-role", auth.RoleViewer, []string{client.ID})

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/script-library/"+scriptID, nil)
	req.SetPathValue("scriptID", scriptID)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
	rec := httptest.NewRecorder()
	srv.handleDeleteScriptLibrary(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer DELETE /api/v1/script-library/%s = %d, want 403", scriptID, rec.Code)
	}
}
