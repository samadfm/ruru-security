// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestSoftwareUninstallViewer403 verifies that a viewer (read-only role)
// receives HTTP 403 when creating a software uninstall command via
// POST /api/v1/clients/{clientID}/software/uninstall.
//
// Route: POST /api/v1/clients/{clientID}/software/uninstall
// (router.go:1074), handled by handleCreateSoftwareUninstallCommand
// (software_catalogue.go:593), which calls requireWriteRole before
// decoding the body or touching the store.
//
// The viewer holds RoleViewer on Client A, so requireWriteRole rejects
// the request at the role gate and returns 403 without any catalogue or
// device lookup. A mem store is enough because the gate runs first.
//
// The test fails if the requireWriteRole call is removed from
// handleCreateSoftwareUninstallCommand: without it the viewer's request
// proceeds past the role check and returns 400 on the missing targets
// instead of 403, so the viewer is no longer rejected for being a viewer.
func TestSoftwareUninstallViewer403(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewMemStore()

	clientA, err := store.CreateClient(ctx, Client{
		ID:   "11111111-1111-4111-8111-111111111111",
		Name: "Viewer Client Ltd",
	})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	viewer := makeTestAdmin("viewer", auth.RoleViewer, []string{clientA.ID})
	srv := &Server{deps: Dependencies{Store: store}}

	req := httptest.NewRequest(http.MethodPost,
		"/api/v1/clients/"+clientA.ID+"/software/uninstall", jsonBody(map[string]any{}))
	req.SetPathValue("clientID", clientA.ID)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
	rec := httptest.NewRecorder()
	srv.handleCreateSoftwareUninstallCommand(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer POST /api/v1/clients/%s/software/uninstall = %d, want 403",
			clientA.ID, rec.Code)
	}
}
