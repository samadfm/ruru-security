// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ruru-security/ruru/internal/server/auth"
)

// TestWindowsUpdateInstallViewer403 verifies that a RoleViewer receives HTTP
// 403 on POST /api/v1/clients/{clientID}/updates/install before any store or
// step-up access. handleCreateWindowsUpdateInstallCommand calls
// requireWriteRole first, so the rejection is role-driven. The test fails if
// that gate is removed.
func TestWindowsUpdateInstallViewer403(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()

	clientA, err := store.CreateClient(ctx, Client{ID: "wui-install-client-a", Name: "Client A"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	viewer := makeTestAdmin("viewer", auth.RoleViewer, []string{clientA.ID})
	srv := &Server{deps: Dependencies{Store: store}}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients/"+clientA.ID+"/updates/install", jsonBody(map[string]any{
		"targets": []string{"device-1"},
		"kb":      "KB5048685",
	}))
	req.SetPathValue("clientID", clientA.ID)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Session{}, viewer))
	rec := httptest.NewRecorder()
	srv.handleCreateWindowsUpdateInstallCommand(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer: POST %s returned %d, want 403: %s", req.URL.Path, rec.Code, rec.Body.String())
	}
}
