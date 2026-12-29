// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestSoftwareCatalogueCreateViewer403 verifies that a RoleViewer receives HTTP
// 403 on POST /api/v1/software-catalogue before any store access.
//
// handleCreateSoftwareCatalogueEntry allows only auth.RoleOwner, so a viewer is
// rejected on the first line of the handler. The route exists in router.go at
// POST /api/v1/software-catalogue and does not need any tenant or path values.
//
// The test fails if the role check is removed: without it the viewer reaches
// CreateSoftwareCatalogueEntry on the MemStore, which performs no role check,
// and the create returns 201 instead of 403. Only the status code is asserted,
// not the message text.
func TestSoftwareCatalogueCreateViewer403(t *testing.T) {
	store := NewMemStore()

	viewer := makeTestAdmin("viewer-catalogue-create", auth.RoleViewer, nil)
	srv := &Server{deps: Dependencies{Store: store}}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/software-catalogue", jsonBody(map[string]any{
		"package_id":       "Test.Catalogue.Create.Package",
		"source":           "winget",
		"version":          "1.0.0",
		"installer_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"display_name":     "Test Catalogue Create Package",
	}))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
	rec := httptest.NewRecorder()
	srv.handleCreateSoftwareCatalogueEntry(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer: POST %s returned %d, want 403: %s", req.URL.Path, rec.Code, rec.Body.String())
	}
}
